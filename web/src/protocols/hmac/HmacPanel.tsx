import { useEffect, useMemo, useState } from 'react';
import { BitFlipGrid } from '../../components/ui/BitFlipGrid';
import { ExplainPanel } from '../../components/ui/ExplainPanel';
import { ProtocolBlueprint, type BlueprintStep } from '../../components/ui/ProtocolBlueprint';
import { SubBlockCard } from '../../components/ui/SubBlockCard';
import { Term } from '../../components/ui/Term';
import {
  byteToBits8,
  bytesToHex,
  countDiffBitsBytes,
  formatByteHex,
} from '../../lib/bits';
import {
  computeHmacSha256Trace,
  decodeHexBytes,
  flipBitInBytes,
  type HmacSha256Trace,
} from '../../lib/wasm';
import type { DrillDownTarget } from '../../navigation/contextStack';
import {
  HMAC_INNER_RUST_SNIPPET,
  HMAC_KEY_NORM_RUST_SNIPPET,
  HMAC_OUTER_RUST_SNIPPET,
  HMAC_PADS_RUST_SNIPPET,
  HMAC_PRESETS,
  RFC_2104_URL,
  type HmacPreset,
} from './snippets';

interface HmacPanelProps {
  params: Record<string, string>;
  onUpdateParams: (patch: Record<string, string | null>) => void;
  onDrillDown: (target: DrillDownTarget) => void;
}

type InputMode = 'utf8' | 'hex';
type FlipTarget = 'key' | 'msg';

const HMAC_BLUEPRINT_STEPS: BlueprintStep[] = [
  {
    id: 'hmac-stage-1',
    badge: 'Stage 1',
    title: 'Key Normalization',
    io: 'K → 64-byte block K′',
    summary: 'Hashes keys longer than 64 B via SHA-256, then right-pads with 0x00 to fill one block.',
    accent: 'sky',
  },
  {
    id: 'hmac-stage-2',
    badge: 'Stage 2',
    title: 'Inner & Outer Key Pads',
    io: 'K′ ⊕ ipad / opad → 2 × 64 B',
    summary: 'XORs K′ with 0x36 (ipad) and 0x5c (opad) to derive two independent 512-bit block keys.',
    accent: 'indigo',
  },
  {
    id: 'hmac-stage-3',
    badge: 'Stage 3',
    title: 'Inner Hash Pass',
    io: 'SHA-256((K′ ⊕ ipad) ‖ m) → Hᵢₙ',
    summary: 'Hashes the inner pad followed by the message; click the SHA-256 block to drill inside.',
    accent: 'amber',
  },
  {
    id: 'hmac-stage-4',
    badge: 'Stage 4',
    title: 'Outer Hash Pass & Tag',
    io: 'SHA-256((K′ ⊕ opad) ‖ Hᵢₙ) → MAC',
    summary: 'Wraps Hᵢₙ inside a second keyed SHA-256 pass to defeat Merkle–Damgård length extension.',
    accent: 'emerald',
  },
];

function formatHexGrouped(hex: string): string {
  return hex.match(/.{1,8}/g)?.join(' ') ?? hex;
}

function initialBytes(mode: InputMode, utf8: string, hex: string): Uint8Array {
  if (mode === 'utf8') {
    return new TextEncoder().encode(utf8);
  }
  const cleaned = hex.replace(/^0x/i, '').replace(/[\s_]+/g, '');
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(cleaned)) {
    return new Uint8Array();
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function diffPercent(changedBits: number, totalBits: number): string {
  if (totalBits === 0) return '0.0%';
  return `${((changedBits / totalBits) * 100).toFixed(1)}%`;
}

export function HmacPanel({ params, onUpdateParams, onDrillDown }: HmacPanelProps) {
  const [keyMode, setKeyMode] = useState<InputMode>(() =>
    params.keyMode === 'hex' ? 'hex' : 'utf8',
  );
  const [keyUtf8, setKeyUtf8] = useState<string>(() =>
    params.key !== undefined ? params.key : 'Jefe',
  );
  const [keyHex, setKeyHex] = useState<string>(() =>
    params.keyHex !== undefined ? params.keyHex : '4a656665',
  );
  const [keyHexError, setKeyHexError] = useState<string | null>(null);

  const [msgMode, setMsgMode] = useState<InputMode>(() =>
    params.msgMode === 'hex' ? 'hex' : 'utf8',
  );
  const [msgUtf8, setMsgUtf8] = useState<string>(() =>
    params.msg !== undefined ? params.msg : 'what do ya want for nothing?',
  );
  const [msgHex, setMsgHex] = useState<string>(() =>
    params.msgHex !== undefined
      ? params.msgHex
      : '7768617420646f2079612077616e7420666f72206e6f7468696e673f',
  );
  const [msgHexError, setMsgHexError] = useState<string | null>(null);

  const [flipTarget, setFlipTarget] = useState<FlipTarget>(() =>
    params.flipTarget === 'key' ? 'key' : 'msg',
  );
  const [flipBit, setFlipBit] = useState<number | null>(() => {
    if (params.flip === undefined) return null;
    const parsed = Number.parseInt(params.flip, 10);
    return Number.isNaN(parsed) || parsed < 0 ? null : parsed;
  });

  const [selectedPadByte, setSelectedPadByte] = useState<number>(0);
  const [copiedMac, setCopiedMac] = useState(false);

  const [keyBytes, setKeyBytes] = useState<Uint8Array>(() =>
    initialBytes(keyMode, keyUtf8, keyHex),
  );
  const [msgBytes, setMsgBytes] = useState<Uint8Array>(() =>
    initialBytes(msgMode, msgUtf8, msgHex),
  );
  const [traceA, setTraceA] = useState<HmacSha256Trace | null>(null);
  const [traceB, setTraceB] = useState<HmacSha256Trace | null>(null);

  // Decode Key bytes
  useEffect(() => {
    let active = true;
    if (keyMode === 'utf8') {
      setKeyHexError(null);
      setKeyBytes(new TextEncoder().encode(keyUtf8));
    } else {
      decodeHexBytes(keyHex)
        .then((bytes) => {
          if (!active) return;
          setKeyHexError(null);
          setKeyBytes(bytes);
        })
        .catch((err: unknown) => {
          if (!active) return;
          setKeyHexError(err instanceof Error ? err.message : String(err));
        });
    }
    return () => {
      active = false;
    };
  }, [keyMode, keyUtf8, keyHex]);

  // Decode Message bytes
  useEffect(() => {
    let active = true;
    if (msgMode === 'utf8') {
      setMsgHexError(null);
      setMsgBytes(new TextEncoder().encode(msgUtf8));
    } else {
      decodeHexBytes(msgHex)
        .then((bytes) => {
          if (!active) return;
          setMsgHexError(null);
          setMsgBytes(bytes);
        })
        .catch((err: unknown) => {
          if (!active) return;
          setMsgHexError(err instanceof Error ? err.message : String(err));
        });
    }
    return () => {
      active = false;
    };
  }, [msgMode, msgUtf8, msgHex]);

  // Clamp flipBit when active target buffer shrinks
  const flipBuffer = flipTarget === 'key' ? keyBytes : msgBytes;
  useEffect(() => {
    const maxBits = flipBuffer.length * 8;
    if (flipBit !== null && (maxBits === 0 || flipBit >= maxBits)) {
      setFlipBit(null);
    }
  }, [flipBuffer.length, flipBit]);

  // Compute Trace A and optional differential Trace B
  useEffect(() => {
    let active = true;
    async function run() {
      const primary = await computeHmacSha256Trace(keyBytes, msgBytes);
      if (!active) return;
      setTraceA(primary);

      const targetBytes = flipTarget === 'key' ? keyBytes : msgBytes;
      if (flipBit !== null && flipBit < targetBytes.length * 8) {
        const mutated = await flipBitInBytes(targetBytes, flipBit);
        const secondary =
          flipTarget === 'key'
            ? await computeHmacSha256Trace(mutated, msgBytes)
            : await computeHmacSha256Trace(keyBytes, mutated);
        if (!active) return;
        setTraceB(secondary);
      } else {
        setTraceB(null);
      }
    }
    run().catch(() => {
      // WASM error is surfaced globally in App header
    });
    return () => {
      active = false;
    };
  }, [keyBytes, msgBytes, flipTarget, flipBit]);

  // Sync URL state for deep-linking & drill-down return preservation
  useEffect(() => {
    onUpdateParams({
      tab: 'hmac',
      keyMode,
      key: keyMode === 'utf8' ? keyUtf8 : null,
      keyHex: keyMode === 'hex' ? keyHex : null,
      msgMode,
      msg: msgMode === 'utf8' ? msgUtf8 : null,
      msgHex: msgMode === 'hex' ? msgHex : null,
      flipTarget: flipBit !== null ? flipTarget : null,
      flip: flipBit !== null ? String(flipBit) : null,
    });
  }, [keyMode, keyUtf8, keyHex, msgMode, msgUtf8, msgHex, flipTarget, flipBit, onUpdateParams]);

  const applyPreset = (preset: HmacPreset) => {
    setKeyMode(preset.keyMode);
    if (preset.keyMode === 'utf8') {
      setKeyUtf8(preset.keyValue);
      setKeyHex(bytesToHex(new TextEncoder().encode(preset.keyValue)));
    } else {
      setKeyHex(preset.keyValue);
    }
    setMsgMode(preset.msgMode);
    if (preset.msgMode === 'utf8') {
      setMsgUtf8(preset.msgValue);
      setMsgHex(bytesToHex(new TextEncoder().encode(preset.msgValue)));
    } else {
      setMsgHex(preset.msgValue);
    }
    setFlipBit(null);
  };

  const switchKeyMode = (next: InputMode) => {
    if (next === keyMode) return;
    if (next === 'hex') {
      setKeyHex(bytesToHex(keyBytes));
    } else {
      setKeyUtf8(new TextDecoder().decode(keyBytes));
    }
    setKeyMode(next);
  };

  const switchMsgMode = (next: InputMode) => {
    if (next === msgMode) return;
    if (next === 'hex') {
      setMsgHex(bytesToHex(msgBytes));
    } else {
      setMsgUtf8(new TextDecoder().decode(msgBytes));
    }
    setMsgMode(next);
  };

  const copyMac = async () => {
    if (!traceA) return;
    await navigator.clipboard.writeText(traceA.mac_hex);
    setCopiedMac(true);
    setTimeout(() => setCopiedMac(false), 1500);
  };

  const diffStats = useMemo(() => {
    if (!traceA || !traceB) return null;
    return {
      kPrimeBits: countDiffBitsBytes(
        traceA.key_step.normalized_key_bytes,
        traceB.key_step.normalized_key_bytes,
      ),
      ipadBits: countDiffBitsBytes(traceA.ipad_key_bytes, traceB.ipad_key_bytes),
      opadBits: countDiffBitsBytes(traceA.opad_key_bytes, traceB.opad_key_bytes),
      innerBits: countDiffBitsBytes(traceA.inner_hash_bytes, traceB.inner_hash_bytes),
      macBits: countDiffBitsBytes(traceA.mac_bytes, traceB.mac_bytes),
    };
  }, [traceA, traceB]);

  const drillIntoSha256 = (contextLabel: string, hexInput: string) => {
    onDrillDown({
      protocolId: 'sha256',
      contextLabel,
      params: { mode: 'hex', hex: hexInput },
    });
  };

  const kPrimeByte = traceA?.key_step.normalized_key_bytes[selectedPadByte] ?? 0;
  const ipadResultByte = traceA?.ipad_key_bytes[selectedPadByte] ?? 0x36;
  const opadResultByte = traceA?.opad_key_bytes[selectedPadByte] ?? 0x5c;
  const kPrimeBits = byteToBits8(kPrimeByte);
  const ipadConstBits = byteToBits8(0x36);
  const opadConstBits = byteToBits8(0x5c);
  const ipadResultBits = byteToBits8(ipadResultByte);
  const opadResultBits = byteToBits8(opadResultByte);

  const naivePrefixInputHex = useMemo(
    () => bytesToHex(keyBytes) + bytesToHex(msgBytes),
    [keyBytes, msgBytes],
  );

  return (
    <div className="space-y-6">
      <ProtocolBlueprint
        title="HMAC-SHA256 Blueprint"
        subtitle="Nested keyed-hash pipeline (RFC 2104) — click any stage to jump to it."
        steps={HMAC_BLUEPRINT_STEPS}
      />

      {/* Live Reactive Calculator */}
      <section className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">Live HMAC-SHA256 Calculator</h3>
            <p className="text-xs text-slate-400">
              Edit secret key <code className="font-mono text-sky-300">K</code> or message{' '}
              <code className="font-mono text-indigo-300">m</code>, load an official RFC 4231
              vector, or flip a single bit to watch diffusion across both SHA-256 passes.
            </p>
          </div>
        </div>

        {/* Presets */}
        <div className="flex flex-wrap gap-2">
          {HMAC_PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => applyPreset(preset)}
              title={preset.note}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950/80 px-2.5 py-1.5 text-xs text-slate-200 transition hover:border-indigo-400/60 hover:bg-slate-800/80"
            >
              <span className="font-medium">{preset.label}</span>
              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                {preset.badge}
              </span>
            </button>
          ))}
        </div>

        {/* Dual Inputs: Key & Message */}
        <div className="grid gap-4 lg:grid-cols-2">
          {/* Secret Key K */}
          <div className="space-y-2 rounded-xl border border-slate-800/90 bg-slate-950/60 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs font-semibold text-sky-300">Secret Key K</span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10.5px] text-slate-300">
                  {keyBytes.length} B
                </span>
                {keyBytes.length > 64 && (
                  <span className="rounded border border-violet-500/40 bg-violet-500/15 px-1.5 py-0.5 font-mono text-[10px] text-violet-200">
                    &gt; 64 B → SHA-256(K)
                  </span>
                )}
              </div>
              <div className="inline-flex rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => switchKeyMode('utf8')}
                  className={`rounded-md px-2 py-0.5 font-medium transition ${
                    keyMode === 'utf8'
                      ? 'bg-sky-500/25 text-sky-100'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  UTF-8
                </button>
                <button
                  type="button"
                  onClick={() => switchKeyMode('hex')}
                  className={`rounded-md px-2 py-0.5 font-mono transition ${
                    keyMode === 'hex'
                      ? 'bg-sky-500/25 text-sky-100'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Hex Bytes
                </button>
              </div>
            </div>

            {keyMode === 'utf8' ? (
              <textarea
                rows={2}
                value={keyUtf8}
                onChange={(e) => setKeyUtf8(e.target.value)}
                placeholder="Enter secret key text..."
                className="w-full rounded-lg border border-slate-700/80 bg-slate-900/90 px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-sky-400 focus:outline-none"
              />
            ) : (
              <textarea
                rows={2}
                value={keyHex}
                onChange={(e) => setKeyHex(e.target.value)}
                placeholder="Enter hex bytes (e.g. 0b0b0b0b...)"
                className="w-full rounded-lg border border-slate-700/80 bg-slate-900/90 px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-sky-400 focus:outline-none"
              />
            )}
            {keyHexError && <p className="font-mono text-[11px] text-rose-300">{keyHexError}</p>}
          </div>

          {/* Message m */}
          <div className="space-y-2 rounded-xl border border-slate-800/90 bg-slate-950/60 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs font-semibold text-indigo-300">Message m</span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10.5px] text-slate-300">
                  {msgBytes.length} B
                </span>
              </div>
              <div className="inline-flex rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => switchMsgMode('utf8')}
                  className={`rounded-md px-2 py-0.5 font-medium transition ${
                    msgMode === 'utf8'
                      ? 'bg-indigo-500/25 text-indigo-100'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  UTF-8
                </button>
                <button
                  type="button"
                  onClick={() => switchMsgMode('hex')}
                  className={`rounded-md px-2 py-0.5 font-mono transition ${
                    msgMode === 'hex'
                      ? 'bg-indigo-500/25 text-indigo-100'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Hex Bytes
                </button>
              </div>
            </div>

            {msgMode === 'utf8' ? (
              <textarea
                rows={2}
                value={msgUtf8}
                onChange={(e) => setMsgUtf8(e.target.value)}
                placeholder="Enter message to authenticate..."
                className="w-full rounded-lg border border-slate-700/80 bg-slate-900/90 px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-400 focus:outline-none"
              />
            ) : (
              <textarea
                rows={2}
                value={msgHex}
                onChange={(e) => setMsgHex(e.target.value)}
                placeholder="Enter hex bytes..."
                className="w-full rounded-lg border border-slate-700/80 bg-slate-900/90 px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-400 focus:outline-none"
              />
            )}
            {msgHexError && <p className="font-mono text-[11px] text-rose-300">{msgHexError}</p>}
          </div>
        </div>

        {/* Live Output Strip */}
        {traceA && (
          <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-4 space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-emerald-200">
                  HMAC-SHA256 Authentication Tag (256 bits)
                </span>
                {diffStats && (
                  <span className="rounded-full border border-amber-400/50 bg-amber-500/15 px-2 py-0.5 font-mono text-[10.5px] text-amber-200">
                    Δ {diffStats.macBits} / 256 bits ({diffPercent(diffStats.macBits, 256)})
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={copyMac}
                className="rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 font-mono text-[11px] text-emerald-100 transition hover:bg-emerald-500/30"
              >
                {copiedMac ? 'Copied!' : 'Copy Hex'}
              </button>
            </div>
            <div className="font-mono text-sm tracking-wide break-all text-emerald-300">
              {formatHexGrouped(traceA.mac_hex)}
            </div>
            {traceB && (
              <div className="space-y-1 border-t border-emerald-500/20 pt-2">
                <div className="font-mono text-[10.5px] text-amber-200">
                  Trace B (1 bit flipped in {flipTarget === 'key' ? 'Key K' : 'Message m'}):
                </div>
                <div className="font-mono text-xs break-all text-amber-300">
                  {formatHexGrouped(traceB.mac_hex)}
                </div>
              </div>
            )}
          </div>
        )}

        {/* Differential 1-Bit Avalanche Selector */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-slate-300">
              <strong>Differential <Term id="avalanche">Avalanche</Term> Mode:</strong> Click any bit
              below to run <code className="font-mono">Trace A ⊕ Trace B</code>
            </span>
            <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => {
                  setFlipTarget('msg');
                  setFlipBit(null);
                }}
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  flipTarget === 'msg'
                    ? 'bg-amber-500/25 text-amber-100'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Flip Message m
              </button>
              <button
                type="button"
                onClick={() => {
                  setFlipTarget('key');
                  setFlipBit(null);
                }}
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  flipTarget === 'key'
                    ? 'bg-amber-500/25 text-amber-100'
                    : 'text-slate-400 hover:text-white'
                }`}
              >
                Flip Secret Key K
              </button>
            </div>
          </div>

          <BitFlipGrid
            bytes={flipBuffer}
            flipBit={flipBit}
            onFlipBit={setFlipBit}
            label={flipTarget === 'key' ? 'Secret Key K Bits' : 'Message m Bits'}
          />
        </div>
      </section>

      {traceA && (
        <>
          {/* STAGE 1: Key Normalization */}
          <section
            id="hmac-stage-1"
            className="scroll-mt-24 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/55 p-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="rounded border border-sky-500/40 bg-sky-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-sky-200">
                  Stage 1
                </span>
                <h3 className="text-base font-semibold text-white">
                  Key Normalization (<code className="font-mono text-sky-300">K → K′</code>)
                </h3>
              </div>
              {diffStats && (
                <span className="rounded-full border border-amber-400/40 bg-amber-500/15 px-2.5 py-0.5 font-mono text-[11px] text-amber-200">
                  K′ diff: {diffStats.kPrimeBits} / 512 bits
                </span>
              )}
            </div>

            {/* Active Branch Decision Banner */}
            <div className="grid gap-3 md:grid-cols-2">
              <div
                className={`rounded-xl border p-3.5 text-xs transition ${
                  !traceA.key_step.was_hashed
                    ? 'border-sky-400/60 bg-sky-950/30 text-slate-100'
                    : 'border-slate-800 bg-slate-950/40 text-slate-500'
                }`}
              >
                <div className="mb-1 flex items-center justify-between">
                  <span className="font-semibold">Path A: |K| ≤ 64 bytes</span>
                  {!traceA.key_step.was_hashed && (
                    <span className="rounded bg-sky-500/25 px-1.5 py-0.5 font-mono text-[10px] text-sky-200">
                      ACTIVE ({traceA.key_step.original_key_len} B)
                    </span>
                  )}
                </div>
                <p className="leading-relaxed">
                  Keep <code className="font-mono">K</code> verbatim and append{' '}
                  <code className="font-mono">64 − |K|</code> zero bytes (
                  <code className="font-mono">0x00</code>) to reach SHA-256’s 64-byte block size{' '}
                  <code className="font-mono">B</code>.
                </p>
              </div>

              <div
                className={`rounded-xl border p-3.5 text-xs transition ${
                  traceA.key_step.was_hashed
                    ? 'border-violet-400/60 bg-violet-950/30 text-slate-100'
                    : 'border-slate-800 bg-slate-950/40 text-slate-500'
                }`}
              >
                <div className="mb-1 flex items-center justify-between">
                  <span className="font-semibold">Path B: |K| &gt; 64 bytes</span>
                  {traceA.key_step.was_hashed && (
                    <span className="rounded bg-violet-500/25 px-1.5 py-0.5 font-mono text-[10px] text-violet-200">
                      ACTIVE ({traceA.key_step.original_key_len} B)
                    </span>
                  )}
                </div>
                <p className="leading-relaxed">
                  Hash <code className="font-mono">K</code> first with{' '}
                  <code className="font-mono">SHA-256(K)</code> (32 B), then append 32{' '}
                  <code className="font-mono">0x00</code> bytes to form{' '}
                  <code className="font-mono">K′</code>.
                </p>
              </div>
            </div>

            {/* Embedded Key-Hash SHA-256 Sub-Block when |K| > 64 */}
            {traceA.key_step.was_hashed && traceA.key_step.hashed_key_hex && (
              <SubBlockCard
                protocolCode="1.1"
                protocolName="SHA-256"
                accent="violet"
                title="Long-Key Compression Pass"
                formula={
                  <>
                    SHA-256(K<sub>{traceA.key_step.original_key_len} B</sub>) → 32-byte digest
                  </>
                }
                actionLabel="Inspect Key Hash in SHA-256"
                onInspect={() =>
                  drillIntoSha256(
                    `HMAC Key Hash: SHA-256(K, ${traceA.key_step.original_key_len} B)`,
                    traceA.key_step.original_key_hex,
                  )
                }
              >
                <div className="rounded-lg border border-violet-500/30 bg-slate-950/70 px-3 py-2 font-mono text-xs break-all text-violet-200">
                  {formatHexGrouped(traceA.key_step.hashed_key_hex)}
                </div>
              </SubBlockCard>
            )}

            {/* 64-byte K' Grid */}
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-slate-200">
                  Block-Sized Key <code className="font-mono text-sky-300">K′[0..63]</code> (64 bytes
                  = 512 bits)
                </span>
                <div className="flex flex-wrap items-center gap-3 font-mono text-[10.5px]">
                  <span className="inline-flex items-center gap-1 text-sky-300">
                    <span className="h-2.5 w-2.5 rounded-sm bg-sky-500/40 ring-1 ring-sky-400/60" />
                    {traceA.key_step.was_hashed ? 'SHA-256(K) (32 B)' : `Key bytes (${traceA.key_step.original_key_len} B)`}
                  </span>
                  <span className="inline-flex items-center gap-1 text-slate-400">
                    <span className="h-2.5 w-2.5 rounded-sm bg-slate-800 ring-1 ring-slate-600" />
                    0x00 padding ({traceA.key_step.zero_pad_bytes} B)
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-8 gap-1 sm:grid-cols-16">
                {traceA.key_step.normalized_key_bytes.map((byte, idx) => {
                  const keyLen = traceA.key_step.was_hashed ? 32 : traceA.key_step.original_key_len;
                  const isPad = idx >= keyLen;
                  const changed =
                    traceB !== null && traceB.key_step.normalized_key_bytes[idx] !== byte;
                  return (
                    <button
                      key={idx}
                      type="button"
                      onClick={() => setSelectedPadByte(idx)}
                      title={`K'[${idx}] = 0x${formatByteHex(byte)} — click to inspect XOR in Stage 2`}
                      className={`rounded border px-1 py-1 text-center font-mono text-[11px] transition ${
                        changed
                          ? 'border-amber-400 bg-amber-500/25 text-amber-100'
                          : isPad
                            ? 'border-slate-800 bg-slate-950/70 text-slate-500 hover:border-slate-600'
                            : traceA.key_step.was_hashed
                              ? 'border-violet-500/40 bg-violet-500/15 text-violet-200 hover:border-violet-400'
                              : 'border-sky-500/40 bg-sky-500/15 text-sky-200 hover:border-sky-400'
                      }`}
                    >
                      {formatByteHex(byte)}
                    </button>
                  );
                })}
              </div>
            </div>

            <ExplainPanel
              title="Why HMAC normalizes every key to exactly 64 bytes (block size B)"
              specRef="RFC 2104 §2"
              specUrl={RFC_2104_URL}
              rustCode={HMAC_KEY_NORM_RUST_SNIPPET}
              rustSourcePath="crates/crypto-core/src/hmac.rs"
            >
              <p>
                SHA-256 absorbs input in <strong>64-byte (512-bit) blocks</strong>. Making{' '}
                <code className="font-mono">K′</code> exactly 64 bytes guarantees that{' '}
                <code className="font-mono">K′ ⊕ ipad</code> and{' '}
                <code className="font-mono">K′ ⊕ opad</code> each occupy{' '}
                <strong>exactly Block 1</strong> of their respective SHA-256 invocations, turning
                Block 1’s output state <code className="font-mono">H<sup>1</sup></code> into a
                secret keyed IV for the rest of the pass.
              </p>
              <p>
                <strong>Subtle cryptographic caveat:</strong> Because short keys are right-padded
                with <code className="font-mono">0x00</code>, keys <code className="font-mono">K</code>{' '}
                and <code className="font-mono">K ‖ 0x00</code> produce the identical{' '}
                <code className="font-mono">K′</code> and identical MACs (and any key longer than 64
                bytes is equivalent to its 32-byte digest <code className="font-mono">SHA-256(K)</code>
                ). In practice, generate fixed-length 32-byte uniform random keys.
              </p>
            </ExplainPanel>
          </section>

          {/* STAGE 2: Inner & Outer Key Pads */}
          <section
            id="hmac-stage-2"
            className="scroll-mt-24 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/55 p-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="rounded border border-indigo-500/40 bg-indigo-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-indigo-200">
                  Stage 2
                </span>
                <h3 className="text-base font-semibold text-white">
                  Inner &amp; Outer Key Pads (<Term id="ipad">ipad = 0x36</Term> ·{' '}
                  <Term id="opad">opad = 0x5c</Term>)
                </h3>
              </div>
              {diffStats && (
                <span className="rounded-full border border-amber-400/40 bg-amber-500/15 px-2.5 py-0.5 font-mono text-[11px] text-amber-200">
                  Pad diffs: {diffStats.ipadBits} bits (ipad) · {diffStats.opadBits} bits (opad)
                </span>
              )}
            </div>

            {/* Interactive Single-Byte Bitwise XOR Microscope */}
            <div className="rounded-xl border border-indigo-500/30 bg-slate-950/70 p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-slate-100">
                  Bitwise <Term id="xor">XOR</Term> Microscope — Byte{' '}
                  <code className="font-mono text-indigo-300">i = {selectedPadByte}</code>
                </span>
                <span className="font-mono text-[11px] text-slate-400">
                  Click any byte in the 64-byte grids below to inspect it
                </span>
              </div>

              <div className="grid gap-3 md:grid-cols-2 font-mono text-xs">
                {/* ipad calculation */}
                <div className="space-y-1.5 rounded-lg border border-indigo-500/30 bg-indigo-950/20 p-3">
                  <div className="flex justify-between text-[11px] text-indigo-200">
                    <span>
                      Inner Key Byte: K<sub>ipad</sub>[{selectedPadByte}]
                    </span>
                    <span>
                      0x{formatByteHex(kPrimeByte)} ⊕ 0x36 = 0x{formatByteHex(ipadResultByte)}
                    </span>
                  </div>
                  <div className="space-y-1 text-[11px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="w-16 text-sky-300">K′[{selectedPadByte}]</span>
                      <div className="flex flex-1 gap-1">
                        {kPrimeBits.map((b, i) => (
                          <span
                            key={i}
                            className="flex-1 rounded bg-slate-900 py-0.5 text-center text-sky-200"
                          >
                            {b}
                          </span>
                        ))}
                      </div>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="w-16 text-indigo-300">⊕ 0x36</span>
                      <div className="flex flex-1 gap-1">
                        {ipadConstBits.map((b, i) => (
                          <span
                            key={i}
                            className={`flex-1 rounded py-0.5 text-center ${
                              b !== opadConstBits[i]
                                ? 'bg-indigo-500/25 text-indigo-100 ring-1 ring-indigo-400/40'
                                : 'bg-slate-900 text-slate-400'
                            }`}
                          >
                            {b}
                          </span>
                        ))}
                      </div>
                    </div>
                    <div className="flex items-center justify-between gap-2 border-t border-indigo-500/20 pt-1">
                      <span className="w-16 font-semibold text-indigo-200">Result</span>
                      <div className="flex flex-1 gap-1">
                        {ipadResultBits.map((b, i) => (
                          <span
                            key={i}
                            className="flex-1 rounded bg-indigo-500/20 py-0.5 text-center font-semibold text-indigo-100"
                          >
                            {b}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>

                {/* opad calculation */}
                <div className="space-y-1.5 rounded-lg border border-amber-500/30 bg-amber-950/20 p-3">
                  <div className="flex justify-between text-[11px] text-amber-200">
                    <span>
                      Outer Key Byte: K<sub>opad</sub>[{selectedPadByte}]
                    </span>
                    <span>
                      0x{formatByteHex(kPrimeByte)} ⊕ 0x5c = 0x{formatByteHex(opadResultByte)}
                    </span>
                  </div>
                  <div className="space-y-1 text-[11px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="w-16 text-sky-300">K′[{selectedPadByte}]</span>
                      <div className="flex flex-1 gap-1">
                        {kPrimeBits.map((b, i) => (
                          <span
                            key={i}
                            className="flex-1 rounded bg-slate-900 py-0.5 text-center text-sky-200"
                          >
                            {b}
                          </span>
                        ))}
                      </div>
                    </div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="w-16 text-amber-300">⊕ 0x5c</span>
                      <div className="flex flex-1 gap-1">
                        {opadConstBits.map((b, i) => (
                          <span
                            key={i}
                            className={`flex-1 rounded py-0.5 text-center ${
                              b !== ipadConstBits[i]
                                ? 'bg-amber-500/25 text-amber-100 ring-1 ring-amber-400/40'
                                : 'bg-slate-900 text-slate-400'
                            }`}
                          >
                            {b}
                          </span>
                        ))}
                      </div>
                    </div>
                    <div className="flex items-center justify-between gap-2 border-t border-amber-500/20 pt-1">
                      <span className="w-16 font-semibold text-amber-200">Result</span>
                      <div className="flex flex-1 gap-1">
                        {opadResultBits.map((b, i) => (
                          <span
                            key={i}
                            className="flex-1 rounded bg-amber-500/20 py-0.5 text-center font-semibold text-amber-100"
                          >
                            {b}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>

            {/* Side-by-side 64-byte pad grids */}
            <div className="grid gap-4 lg:grid-cols-2">
              <div className="space-y-1.5">
                <div className="text-xs font-semibold text-indigo-200">
                  K<sub>ipad</sub> = K′ ⊕ 0x36 (64 B)
                </div>
                <div className="grid grid-cols-8 gap-1">
                  {traceA.ipad_key_bytes.map((byte, idx) => {
                    const changed = traceB !== null && traceB.ipad_key_bytes[idx] !== byte;
                    const selected = idx === selectedPadByte;
                    return (
                      <button
                        key={idx}
                        type="button"
                        onClick={() => setSelectedPadByte(idx)}
                        className={`rounded border px-1 py-1 font-mono text-[10.5px] transition ${
                          selected
                            ? 'border-white bg-indigo-500/40 text-white ring-1 ring-white/50'
                            : changed
                              ? 'border-amber-400 bg-amber-500/25 text-amber-100'
                              : 'border-indigo-500/30 bg-indigo-950/30 text-indigo-200 hover:border-indigo-400'
                        }`}
                      >
                        {formatByteHex(byte)}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="text-xs font-semibold text-amber-200">
                  K<sub>opad</sub> = K′ ⊕ 0x5c (64 B)
                </div>
                <div className="grid grid-cols-8 gap-1">
                  {traceA.opad_key_bytes.map((byte, idx) => {
                    const changed = traceB !== null && traceB.opad_key_bytes[idx] !== byte;
                    const selected = idx === selectedPadByte;
                    return (
                      <button
                        key={idx}
                        type="button"
                        onClick={() => setSelectedPadByte(idx)}
                        className={`rounded border px-1 py-1 font-mono text-[10.5px] transition ${
                          selected
                            ? 'border-white bg-amber-500/40 text-white ring-1 ring-white/50'
                            : changed
                              ? 'border-amber-400 bg-amber-500/25 text-amber-100'
                              : 'border-amber-500/30 bg-amber-950/30 text-amber-200 hover:border-amber-400'
                        }`}
                      >
                        {formatByteHex(byte)}
                      </button>
                    );
                  })}
                </div>
              </div>
            </div>

            <ExplainPanel
              title="Why the magic constants 0x36 (ipad) and 0x5c (opad)?"
              specRef="RFC 2104 §2"
              specUrl={RFC_2104_URL}
              rustCode={HMAC_PADS_RUST_SNIPPET}
              rustSourcePath="crates/crypto-core/src/hmac.rs"
            >
              <p>
                HMAC’s security proof (Bellare–Canetti–Krawczyk) assumes the inner and outer hash
                calls use two <strong>independent keys</strong>. Rather than requiring callers to
                manage two separate secret keys, HMAC derives both from <code className="font-mono">K′</code>{' '}
                by XORing with fixed constants <code className="font-mono">0x36 = 00110110₂</code>{' '}
                and <code className="font-mono">0x5c = 01011100₂</code>.
              </p>
              <p>
                Notice their XOR: <code className="font-mono">0x36 ⊕ 0x5c = 0x6a = 01101010₂</code>,
                which has Hamming weight <strong>4 out of 8 bits</strong>. Repeated across 64 bytes,{' '}
                <code className="font-mono">K′ ⊕ ipad</code> and{' '}
                <code className="font-mono">K′ ⊕ opad</code> are guaranteed to differ in{' '}
                <strong>256 of 512 bits (50%)</strong>, ensuring the first SHA-256 compression block
                of the inner and outer passes land in completely unrelated internal states.
              </p>
            </ExplainPanel>
          </section>

          {/* STAGE 3: Inner Hash Pass */}
          <section
            id="hmac-stage-3"
            className="scroll-mt-24 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/55 p-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="rounded border border-amber-500/40 bg-amber-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-amber-200">
                  Stage 3
                </span>
                <h3 className="text-base font-semibold text-white">
                  Inner Hash Pass —{' '}
                  <code className="font-mono text-amber-300">
                    H<sub>in</sub> = SHA-256((K′ ⊕ ipad) ‖ m)
                  </code>
                </h3>
              </div>
              {diffStats && (
                <span className="rounded-full border border-amber-400/40 bg-amber-500/15 px-2.5 py-0.5 font-mono text-[11px] text-amber-200">
                  H<sub>in</sub> diff: {diffStats.innerBits} / 256 bits (
                  {diffPercent(diffStats.innerBits, 256)})
                </span>
              )}
            </div>

            {/* Segmented Concatenation Preview */}
            <div className="grid gap-2 md:grid-cols-[1fr_auto_1fr] items-stretch text-xs">
              <div className="rounded-xl border border-indigo-500/35 bg-indigo-950/25 p-3 space-y-1">
                <div className="flex items-center justify-between font-mono text-[11px] text-indigo-200">
                  <span>Block 1: K′ ⊕ ipad</span>
                  <span>64 B</span>
                </div>
                <div className="font-mono text-[11px] break-all text-slate-300">
                  {traceA.ipad_key_hex.slice(0, 32)}…{traceA.ipad_key_hex.slice(-16)}
                </div>
              </div>

              <div className="flex items-center justify-center font-mono text-base font-bold text-slate-500">
                ‖
              </div>

              <div className="rounded-xl border border-sky-500/35 bg-sky-950/25 p-3 space-y-1">
                <div className="flex items-center justify-between font-mono text-[11px] text-sky-200">
                  <span>Message m</span>
                  <span>{traceA.message_bytes.length} B</span>
                </div>
                <div className="font-mono text-[11px] break-all text-slate-300">
                  {traceA.message_hex.length === 0
                    ? '(empty — 0 bytes)'
                    : traceA.message_hex.length > 64
                      ? `${traceA.message_hex.slice(0, 48)}…${traceA.message_hex.slice(-16)}`
                      : traceA.message_hex}
                </div>
              </div>
            </div>

            {/* Clickable Embedded SHA-256 Sub-Block */}
            <SubBlockCard
              protocolCode="1.1"
              protocolName="SHA-256"
              accent="amber"
              title="Inner Compression & Digest"
              formula={
                <>
                  Input: {traceA.inner_input_bytes.length} B ({Math.floor((traceA.inner_input_bytes.length + 9 + 63) / 64)}{' '}
                  padded 64 B blocks) → 32-byte H<sub>in</sub>
                </>
              }
              actionLabel="Inspect Inner SHA-256"
              onInspect={() =>
                drillIntoSha256(
                  'HMAC Inner: SHA-256((K′ ⊕ ipad) ‖ m)',
                  traceA.inner_input_hex,
                )
              }
            >
              <div className="space-y-1.5">
                <div className="font-mono text-[11px] text-amber-200">
                  Output H<sub>in</sub> (32 bytes):
                </div>
                <div className="rounded-lg border border-amber-500/30 bg-slate-950/75 px-3 py-2 font-mono text-xs break-all text-amber-200">
                  {formatHexGrouped(traceA.inner_hash_hex)}
                </div>
                {traceB && (
                  <div className="rounded-lg border border-amber-400/30 bg-amber-950/25 px-3 py-1.5 font-mono text-[11px] break-all text-amber-300">
                    Trace B: {formatHexGrouped(traceB.inner_hash_hex)}
                  </div>
                )}
              </div>
            </SubBlockCard>

            <ExplainPanel
              title="How Block 1 acts as a keyed secret IV (and enables fast precomputation)"
              specRef="RFC 2104 §4"
              specUrl={RFC_2104_URL}
              rustCode={HMAC_INNER_RUST_SNIPPET}
              rustSourcePath="crates/crypto-core/src/hmac.rs"
            >
              <p>
                Click <strong>Inspect Inner SHA-256 →</strong> above and notice what happens in{' '}
                <strong>Block 1</strong> of SHA-256: <code className="font-mono">K′ ⊕ ipad</code>{' '}
                fills all 64 bytes of Block 1 with zero message bytes mixed in yet. Block 1’s output
                state <code className="font-mono">H<sup>1</sup></code> therefore depends{' '}
                <em>only</em> on the secret key <code className="font-mono">K</code>!
              </p>
              <p>
                High-performance TLS and IPsec implementations cache{' '}
                <code className="font-mono">H<sup>1</sup>(K′ ⊕ ipad)</code> and{' '}
                <code className="font-mono">H<sup>1</sup>(K′ ⊕ opad)</code> once per session key,
                saving two full SHA-256 block compressions on every authenticated packet.
              </p>
            </ExplainPanel>
          </section>

          {/* STAGE 4: Outer Hash Pass & Final MAC */}
          <section
            id="hmac-stage-4"
            className="scroll-mt-24 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/55 p-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="rounded border border-emerald-500/40 bg-emerald-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-200">
                  Stage 4
                </span>
                <h3 className="text-base font-semibold text-white">
                  Outer Hash Pass —{' '}
                  <code className="font-mono text-emerald-300">
                    MAC = SHA-256((K′ ⊕ opad) ‖ H<sub>in</sub>)
                  </code>
                </h3>
              </div>
              {diffStats && (
                <span className="rounded-full border border-amber-400/40 bg-amber-500/15 px-2.5 py-0.5 font-mono text-[11px] text-amber-200">
                  MAC diff: {diffStats.macBits} / 256 bits ({diffPercent(diffStats.macBits, 256)})
                </span>
              )}
            </div>

            {/* Fixed 96-byte Outer Input Strip */}
            <div className="grid gap-2 md:grid-cols-[1fr_auto_1fr] items-stretch text-xs">
              <div className="rounded-xl border border-amber-500/35 bg-amber-950/25 p-3 space-y-1">
                <div className="flex items-center justify-between font-mono text-[11px] text-amber-200">
                  <span>Block 1: K′ ⊕ opad</span>
                  <span>64 B</span>
                </div>
                <div className="font-mono text-[11px] break-all text-slate-300">
                  {traceA.opad_key_hex.slice(0, 32)}…{traceA.opad_key_hex.slice(-16)}
                </div>
              </div>

              <div className="flex items-center justify-center font-mono text-base font-bold text-slate-500">
                ‖
              </div>

              <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/25 p-3 space-y-1">
                <div className="flex items-center justify-between font-mono text-[11px] text-emerald-200">
                  <span>
                    Block 2 Payload: H<sub>in</sub>
                  </span>
                  <span>32 B (fixed)</span>
                </div>
                <div className="font-mono text-[11px] break-all text-emerald-200">
                  {traceA.inner_hash_hex}
                </div>
              </div>
            </div>

            {/* Clickable Embedded Outer SHA-256 Sub-Block */}
            <SubBlockCard
              protocolCode="1.1"
              protocolName="SHA-256"
              accent="emerald"
              title="Outer Compression & Final Tag"
              formula="Input: always 96 B (64 B opad key + 32 B inner hash = 2 SHA-256 blocks) → 32-byte MAC"
              actionLabel="Inspect Outer SHA-256"
              onInspect={() =>
                drillIntoSha256(
                  'HMAC Outer: SHA-256((K′ ⊕ opad) ‖ H_in)',
                  traceA.outer_input_hex,
                )
              }
            >
              <div className="space-y-1.5">
                <div className="font-mono text-[11px] text-emerald-200">
                  Final HMAC-SHA256 Tag (32 bytes):
                </div>
                <div className="rounded-lg border border-emerald-500/30 bg-slate-950/75 px-3 py-2 font-mono text-xs break-all text-emerald-300">
                  {formatHexGrouped(traceA.mac_hex)}
                </div>
              </div>
            </SubBlockCard>

            {/* Security Contrast: Naive Prefix MAC vs HMAC */}
            <div className="rounded-xl border border-rose-500/35 bg-rose-950/15 p-4 space-y-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="rounded border border-rose-500/40 bg-rose-500/20 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-200">
                    VULNERABLE COMPARISON
                  </span>
                  <span className="font-semibold text-rose-100">
                    Naive <code className="font-mono">SHA-256(K ‖ m)</code> vs{' '}
                    <Term id="length-extension">Length-Extension Attack</Term>
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    drillIntoSha256('Naive Prefix Hash: SHA-256(K ‖ m)', naivePrefixInputHex)
                  }
                  className="rounded-md border border-rose-400/40 bg-rose-500/15 px-2.5 py-1 font-mono text-[11px] text-rose-200 transition hover:bg-rose-500/30"
                >
                  Inspect Naive SHA-256(K ‖ m) →
                </button>
              </div>
              <p className="leading-relaxed text-slate-300">
                If you skipped the outer pass and published{' '}
                <code className="font-mono text-rose-200">SHA-256(K ‖ m)</code> directly:
                <code className="ml-1.5 font-mono text-rose-300 break-all">
                  {traceA.naive_prefix_mac_hex}
                </code>
                , that 256-bit output IS SHA-256’s raw final{' '}
                <Term id="merkle-damgard">Merkle–Damgård</Term> chaining state{' '}
                <code className="font-mono">H<sup>N</sup></code>. Any attacker who knows{' '}
                <code className="font-mono">|K|</code> can load that digest as the starting IV and
                compute a valid forged tag for{' '}
                <code className="font-mono">K ‖ m ‖ pad ‖ &quot;&amp;admin=true&quot;</code> without
                ever learning <code className="font-mono">K</code>!
              </p>
            </div>

            <ExplainPanel
              title="Why the outer pass defeats Length Extension (and why verification must be constant-time)"
              specRef="RFC 2104 §5–6"
              specUrl={RFC_2104_URL}
              rustCode={HMAC_OUTER_RUST_SNIPPET}
              rustSourcePath="crates/crypto-core/src/hmac.rs"
            >
              <p>
                <strong>Defeating Length Extension:</strong> In Stage 4, the inner digest{' '}
                <code className="font-mono">H<sub>in</sub></code> is never exposed to the attacker —
                it is hashed again under the independent outer key{' '}
                <code className="font-mono">K′ ⊕ opad</code>. Even though the final MAC is still a
                SHA-256 output, extending the <em>outer</em> hash only lets an attacker append bytes
                after <code className="font-mono">H<sub>in</sub></code>, which is not a valid HMAC
                of any extended message <code className="font-mono">m ‖ extra</code> (since the outer
                input is always fixed at 96 bytes).
              </p>
              <p>
                <strong>Constant-Time Verification:</strong> When checking a received tag, never use
                plain <code className="font-mono">==</code> or <code className="font-mono">memcmp</code>{' '}
                that exits on the first differing byte. Use{' '}
                <Term id="constant-time">constant-time comparison</Term> (XOR-accumulating all 32
                bytes) so response latency never leaks how many leading bytes matched.
              </p>
            </ExplainPanel>
          </section>

          {/* Final Output Summary Banner (below Stage 4 for uniform card cadence) */}
          <section className="rounded-2xl border border-emerald-500/35 bg-emerald-950/20 px-5 py-4 text-xs">
            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-emerald-200">
                Final Output: 256-Bit <Term id="hmac">HMAC-SHA256</Term> <Term id="mac">MAC</Term>{' '}
                Tag
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                32 bytes (64 hex chars) · {traceA.key_step.was_hashed ? '3' : '2'} embedded SHA-256
                calls
              </span>
            </div>
            <div className="font-mono text-xs break-all text-emerald-300">
              {formatHexGrouped(traceA.mac_hex)}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
