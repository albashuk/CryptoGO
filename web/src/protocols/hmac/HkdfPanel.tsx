import { useEffect, useMemo, useState } from 'react';
import { AvalancheFlowBar, type AvalancheStageStat } from '../../components/ui/AvalancheFlowBar';
import { BitFlipGrid } from '../../components/ui/BitFlipGrid';
import { ByteDiffGrid, type ByteCellRole } from '../../components/ui/ByteDiffGrid';
import { ExplainPanel } from '../../components/ui/ExplainPanel';
import { ProtocolBlueprint, type BlueprintStep } from '../../components/ui/ProtocolBlueprint';
import { SubBlockCard } from '../../components/ui/SubBlockCard';
import { Term } from '../../components/ui/Term';
import {
  applyBitFlips,
  bytesToHex,
  clampFlipsToLength,
  computeDiffBitSet,
  countDiffBitsBytes,
  formatByteHex,
  parseFlipsParams,
  serializeFlipsParams,
} from '../../lib/bits';
import {
  computeHkdfSha256Trace,
  decodeHexBytes,
  type HkdfSha256Trace,
} from '../../lib/wasm';
import type { DrillDownTarget } from '../../navigation/contextStack';
import {
  HKDF_EXPAND_RUST_SNIPPET,
  HKDF_EXTRACT_RUST_SNIPPET,
  HKDF_PRESETS,
  RFC_5869_URL,
  type HkdfPreset,
} from './snippets';

interface HkdfPanelProps {
  params: Record<string, string>;
  onUpdateParams: (patch: Record<string, string | null>) => void;
  onDrillDown: (target: DrillDownTarget) => void;
}

type InputMode = 'utf8' | 'hex';
type HkdfFlipTarget = 'ikm' | 'salt' | 'info';

const HKDF_BLUEPRINT_STEPS: BlueprintStep[] = [
  {
    id: 'hkdf-stage-1',
    badge: 'Stage 1',
    title: 'Input Roles & Salt Prep',
    io: 'IKM, salt, info, L → normalized inputs',
    summary:
      'Separates raw secret IKM, optional salt (defaults to 32×0x00), context info, and length L.',
    accent: 'sky',
  },
  {
    id: 'hkdf-stage-2',
    badge: 'Stage 2',
    title: 'HKDF-Extract (PRK)',
    io: 'HMAC-SHA256(salt, IKM) → 32 B PRK',
    summary: 'Concentrates raw entropy from IKM into a uniform 256-bit pseudorandom key via HMAC.',
    accent: 'indigo',
  },
  {
    id: 'hkdf-stage-3',
    badge: 'Stage 3',
    title: 'HKDF-Expand (T(1)..T(N))',
    io: 'HMAC-SHA256(PRK, T(i−1) ‖ info ‖ i) → OKM',
    summary:
      'Stretches PRK into L bytes of context-bound output keying material using chained HMAC blocks.',
    accent: 'emerald',
  },
];

const BLOCK_SLICE_COLORS = [
  'border-indigo-400/50 bg-indigo-500/15 text-indigo-200',
  'border-sky-400/50 bg-sky-500/15 text-sky-200',
  'border-violet-400/50 bg-violet-500/15 text-violet-200',
  'border-teal-400/50 bg-teal-500/15 text-teal-200',
  'border-amber-400/50 bg-amber-500/15 text-amber-200',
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

function clampLength(raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback;
  const n = Number.parseInt(raw, 10);
  if (Number.isNaN(n)) return fallback;
  return Math.min(256, Math.max(1, n));
}

export function HkdfPanel({ params, onUpdateParams, onDrillDown }: HkdfPanelProps) {
  const [ikmMode, setIkmMode] = useState<InputMode>(() =>
    params.ikmMode === 'utf8' ? 'utf8' : 'hex',
  );
  const [ikmUtf8, setIkmUtf8] = useState<string>(() => params.ikm ?? 'shared-dh-secret-demo');
  const [ikmHex, setIkmHex] = useState<string>(
    () => params.ikmHex ?? '0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b',
  );
  const [ikmError, setIkmError] = useState<string | null>(null);

  const [saltMode, setSaltMode] = useState<InputMode>(() =>
    params.saltMode === 'utf8' ? 'utf8' : 'hex',
  );
  const [saltUtf8, setSaltUtf8] = useState<string>(() => params.salt ?? '');
  const [saltHex, setSaltHex] = useState<string>(
    () => params.saltHex ?? '000102030405060708090a0b0c',
  );
  const [saltError, setSaltError] = useState<string | null>(null);

  const [infoMode, setInfoMode] = useState<InputMode>(() =>
    params.infoMode === 'utf8' ? 'utf8' : 'hex',
  );
  const [infoUtf8, setInfoUtf8] = useState<string>(() => params.info ?? '');
  const [infoHex, setInfoHex] = useState<string>(() => params.infoHex ?? 'f0f1f2f3f4f5f6f7f8f9');
  const [infoError, setInfoError] = useState<string | null>(null);

  const [okmLen, setOkmLen] = useState<number>(() => clampLength(params.len, 42));
  const [selectedBlockIdx, setSelectedBlockIdx] = useState<number>(() => {
    const parsed = Number.parseInt(params.tblock ?? '0', 10);
    return Number.isNaN(parsed) || parsed < 0 ? 0 : parsed;
  });

  const [flipTarget, setFlipTarget] = useState<HkdfFlipTarget>(() => {
    if (params.flipTarget === 'salt' || params.flipTarget === 'ikm') return params.flipTarget;
    return 'info';
  });
  const [flippedBits, setFlippedBits] = useState<Set<number>>(() => parseFlipsParams(params));

  const [copiedKey, setCopiedKey] = useState<'prk' | 'okm' | null>(null);

  const [ikmBytes, setIkmBytes] = useState<Uint8Array>(() =>
    initialBytes(ikmMode, ikmUtf8, ikmHex),
  );
  const [saltBytes, setSaltBytes] = useState<Uint8Array>(() =>
    initialBytes(saltMode, saltUtf8, saltHex),
  );
  const [infoBytes, setInfoBytes] = useState<Uint8Array>(() =>
    initialBytes(infoMode, infoUtf8, infoHex),
  );
  const [traceA, setTraceA] = useState<HkdfSha256Trace | null>(null);
  const [traceB, setTraceB] = useState<HkdfSha256Trace | null>(null);

  // Decode IKM
  useEffect(() => {
    let active = true;
    if (ikmMode === 'utf8') {
      setIkmError(null);
      setIkmBytes(new TextEncoder().encode(ikmUtf8));
    } else {
      decodeHexBytes(ikmHex)
        .then((b) => {
          if (!active) return;
          setIkmError(null);
          setIkmBytes(b);
        })
        .catch((err: unknown) => {
          if (!active) return;
          setIkmError(err instanceof Error ? err.message : String(err));
        });
    }
    return () => {
      active = false;
    };
  }, [ikmMode, ikmUtf8, ikmHex]);

  // Decode Salt
  useEffect(() => {
    let active = true;
    if (saltMode === 'utf8') {
      setSaltError(null);
      setSaltBytes(new TextEncoder().encode(saltUtf8));
    } else {
      decodeHexBytes(saltHex)
        .then((b) => {
          if (!active) return;
          setSaltError(null);
          setSaltBytes(b);
        })
        .catch((err: unknown) => {
          if (!active) return;
          setSaltError(err instanceof Error ? err.message : String(err));
        });
    }
    return () => {
      active = false;
    };
  }, [saltMode, saltUtf8, saltHex]);

  // Decode Info
  useEffect(() => {
    let active = true;
    if (infoMode === 'utf8') {
      setInfoError(null);
      setInfoBytes(new TextEncoder().encode(infoUtf8));
    } else {
      decodeHexBytes(infoHex)
        .then((b) => {
          if (!active) return;
          setInfoError(null);
          setInfoBytes(b);
        })
        .catch((err: unknown) => {
          if (!active) return;
          setInfoError(err instanceof Error ? err.message : String(err));
        });
    }
    return () => {
      active = false;
    };
  }, [infoMode, infoUtf8, infoHex]);

  const flipBuffer =
    flipTarget === 'ikm' ? ikmBytes : flipTarget === 'salt' ? saltBytes : infoBytes;

  useEffect(() => {
    setFlippedBits((prev) => {
      if (prev.size === 0) return prev;
      const clamped = clampFlipsToLength(prev, flipBuffer.length);
      return clamped.size === prev.size ? prev : clamped;
    });
  }, [flipBuffer.length]);

  // Run HKDF Trace A & optional differential Trace B
  useEffect(() => {
    let active = true;
    async function run() {
      const primary = await computeHkdfSha256Trace(saltBytes, ikmBytes, infoBytes, okmLen);
      if (!active) return;
      setTraceA(primary);

      const targetBytes =
        flipTarget === 'ikm' ? ikmBytes : flipTarget === 'salt' ? saltBytes : infoBytes;
      const validFlips = clampFlipsToLength(flippedBits, targetBytes.length);
      if (validFlips.size > 0) {
        const mutated = applyBitFlips(targetBytes, validFlips);
        const secondary =
          flipTarget === 'ikm'
            ? await computeHkdfSha256Trace(saltBytes, mutated, infoBytes, okmLen)
            : flipTarget === 'salt'
              ? await computeHkdfSha256Trace(mutated, ikmBytes, infoBytes, okmLen)
              : await computeHkdfSha256Trace(saltBytes, ikmBytes, mutated, okmLen);
        if (!active) return;
        setTraceB(secondary);
      } else {
        setTraceB(null);
      }
    }
    run().catch(() => {
      // WASM error surfaced globally
    });
    return () => {
      active = false;
    };
  }, [saltBytes, ikmBytes, infoBytes, okmLen, flipTarget, flippedBits]);

  // Clamp selected expand block
  useEffect(() => {
    if (traceA && selectedBlockIdx >= traceA.blocks.length) {
      setSelectedBlockIdx(Math.max(0, traceA.blocks.length - 1));
    }
  }, [traceA, selectedBlockIdx]);

  // Sync URL params
  useEffect(() => {
    const serialized = serializeFlipsParams(flippedBits, flipBuffer.length);
    onUpdateParams({
      tab: 'hkdf',
      ikmMode,
      ikm: ikmMode === 'utf8' ? ikmUtf8 : null,
      ikmHex: ikmMode === 'hex' ? ikmHex : null,
      saltMode,
      salt: saltMode === 'utf8' ? saltUtf8 : null,
      saltHex: saltMode === 'hex' ? saltHex : null,
      infoMode,
      info: infoMode === 'utf8' ? infoUtf8 : null,
      infoHex: infoMode === 'hex' ? infoHex : null,
      len: String(okmLen),
      tblock: String(selectedBlockIdx),
      flipTarget: flippedBits.size > 0 ? flipTarget : null,
      flips: serialized.flips,
      diffHex: serialized.diffHex,
      flip: null,
    });
  }, [
    ikmMode,
    ikmUtf8,
    ikmHex,
    saltMode,
    saltUtf8,
    saltHex,
    infoMode,
    infoUtf8,
    infoHex,
    okmLen,
    selectedBlockIdx,
    flipTarget,
    flippedBits,
    flipBuffer.length,
    onUpdateParams,
  ]);

  const toggleBit = (bitIdx: number) => {
    setFlippedBits((prev) => {
      const next = new Set(prev);
      if (next.has(bitIdx)) next.delete(bitIdx);
      else next.add(bitIdx);
      return next;
    });
  };

  const stepSingleBit = (delta: number) => {
    const totalBits = flipBuffer.length * 8;
    if (totalBits === 0) return;
    setFlippedBits((prev) => {
      if (prev.size !== 1) return prev;
      const [only] = Array.from(prev);
      return new Set([(only + delta + totalBits) % totalBits]);
    });
  };

  const applyPreset = (preset: HkdfPreset) => {
    setIkmMode(preset.ikmMode);
    if (preset.ikmMode === 'utf8') {
      setIkmUtf8(preset.ikmValue);
      setIkmHex(bytesToHex(new TextEncoder().encode(preset.ikmValue)));
    } else {
      setIkmHex(preset.ikmValue);
    }

    setSaltMode(preset.saltMode);
    if (preset.saltMode === 'utf8') {
      setSaltUtf8(preset.saltValue);
      setSaltHex(bytesToHex(new TextEncoder().encode(preset.saltValue)));
    } else {
      setSaltHex(preset.saltValue);
    }

    setInfoMode(preset.infoMode);
    if (preset.infoMode === 'utf8') {
      setInfoUtf8(preset.infoValue);
      setInfoHex(bytesToHex(new TextEncoder().encode(preset.infoValue)));
    } else {
      setInfoHex(preset.infoValue);
    }

    setOkmLen(preset.length);
    setSelectedBlockIdx(0);
    setFlippedBits(new Set());
  };

  const switchFieldMode = (field: 'ikm' | 'salt' | 'info', next: InputMode) => {
    if (field === 'ikm' && next !== ikmMode) {
      if (next === 'hex') setIkmHex(bytesToHex(ikmBytes));
      else setIkmUtf8(new TextDecoder().decode(ikmBytes));
      setIkmMode(next);
    } else if (field === 'salt' && next !== saltMode) {
      if (next === 'hex') setSaltHex(bytesToHex(saltBytes));
      else setSaltUtf8(new TextDecoder().decode(saltBytes));
      setSaltMode(next);
    } else if (field === 'info' && next !== infoMode) {
      if (next === 'hex') setInfoHex(bytesToHex(infoBytes));
      else setInfoUtf8(new TextDecoder().decode(infoBytes));
      setInfoMode(next);
    }
  };

  const copyHex = async (which: 'prk' | 'okm', hex: string) => {
    await navigator.clipboard.writeText(hex);
    setCopiedKey(which);
    setTimeout(() => setCopiedKey(null), 1500);
  };

  const drillIntoHmac = (
    contextLabel: string,
    keyA: readonly number[],
    msgA: readonly number[],
    keyB?: readonly number[] | null,
    msgB?: readonly number[] | null,
  ) => {
    const drillParams: Record<string, string> = {
      tab: 'hmac',
      keyMode: 'hex',
      keyHex: bytesToHex(keyA),
      msgMode: 'hex',
      msgHex: bytesToHex(msgA),
    };

    const keyDiff = keyB && keyB.length === keyA.length ? computeDiffBitSet(keyA, keyB) : new Set<number>();
    const msgDiff = msgB && msgB.length === msgA.length ? computeDiffBitSet(msgA, msgB) : new Set<number>();

    if (msgDiff.size > 0 && keyDiff.size === 0) {
      const serialized = serializeFlipsParams(msgDiff, msgA.length);
      drillParams.flipTarget = 'msg';
      if (serialized.flips) drillParams.flips = serialized.flips;
      if (serialized.diffHex) drillParams.diffHex = serialized.diffHex;
    } else if (keyDiff.size > 0) {
      const serialized = serializeFlipsParams(keyDiff, keyA.length);
      drillParams.flipTarget = 'key';
      if (serialized.flips) drillParams.flips = serialized.flips;
      if (serialized.diffHex) drillParams.diffHex = serialized.diffHex;
    }

    onDrillDown({
      protocolId: 'hmac',
      contextLabel,
      params: drillParams,
    });
  };

  const propagationStages = useMemo<AvalancheStageStat[] | null>(() => {
    if (!traceA || !traceB) return null;
    const prkDiff = countDiffBitsBytes(traceA.prk_bytes, traceB.prk_bytes);
    const okmDiff = countDiffBitsBytes(traceA.okm_bytes, traceB.okm_bytes);
    const stages: AvalancheStageStat[] = [
      {
        id: 'input',
        label: `Input (${flipTarget.toUpperCase()})`,
        sublabel: `${flippedBits.size} bit${flippedBits.size === 1 ? '' : 's'} inverted`,
        changedBits: flippedBits.size,
        totalBits: Math.max(1, flipBuffer.length * 8),
        stageAnchor: 'hkdf-stage-1',
      },
      {
        id: 'prk',
        label: 'Stage 2: PRK',
        sublabel: prkDiff === 0 ? 'Unchanged (info unused!)' : 'Extract HMAC output',
        changedBits: prkDiff,
        totalBits: 256,
        stageAnchor: 'hkdf-stage-2',
      },
    ];

    traceA.blocks.slice(0, 2).forEach((blk, idx) => {
      const blkB = traceB.blocks[idx];
      if (!blkB) return;
      stages.push({
        id: `t-${blk.counter}`,
        label: `Expand T(${blk.counter})`,
        sublabel: `Counter 0x${formatByteHex(blk.counter)}`,
        changedBits: countDiffBitsBytes(blk.output_block_bytes, blkB.output_block_bytes),
        totalBits: 256,
        stageAnchor: 'hkdf-stage-3',
      });
    });

    stages.push({
      id: 'okm',
      label: `Final OKM (${traceA.requested_len} B)`,
      sublabel: `${traceA.block_count} expand block${traceA.block_count === 1 ? '' : 's'}`,
      changedBits: okmDiff,
      totalBits: Math.max(1, traceA.okm_bytes.length * 8),
    });

    return stages;
  }, [traceA, traceB, flipTarget, flippedBits.size, flipBuffer.length]);

  const activeBlock = traceA?.blocks[selectedBlockIdx] ?? null;
  const activeBlockB = traceB?.blocks[selectedBlockIdx] ?? null;

  const extractDiffBits =
    traceA && traceB
      ? countDiffBitsBytes(traceA.effective_salt_bytes, traceB.effective_salt_bytes) +
        countDiffBitsBytes(traceA.ikm_bytes, traceB.ikm_bytes)
      : 0;
  const expandDiffBits =
    activeBlock && activeBlockB && traceA && traceB
      ? countDiffBitsBytes(traceA.prk_bytes, traceB.prk_bytes) ||
        countDiffBitsBytes(activeBlock.hmac_input_bytes, activeBlockB.hmac_input_bytes)
      : 0;

  return (
    <div className="space-y-6">
      <ProtocolBlueprint
        title="HKDF-SHA256 Blueprint"
        subtitle="Extract-and-Expand key derivation (RFC 5869) — click any stage to jump to it."
        steps={HKDF_BLUEPRINT_STEPS}
      />

      {/* Live Reactive Calculator */}
      <section className="space-y-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
        <div>
          <h3 className="text-sm font-semibold text-white">Live HKDF-SHA256 Calculator</h3>
          <p className="text-xs text-slate-400">
            Load an official RFC 5869 Appendix A vector or customize{' '}
            <code className="font-mono text-sky-300">IKM</code>,{' '}
            <code className="font-mono text-indigo-300">salt</code>,{' '}
            <code className="font-mono text-amber-300">info</code>, and desired length{' '}
            <code className="font-mono text-emerald-300">L</code>. Any flipped bits propagate
            straight down through <code className="font-mono">HMAC-SHA256</code> into{' '}
            <code className="font-mono">SHA-256</code>.
          </p>
        </div>

        {/* Presets */}
        <div className="flex flex-wrap gap-2">
          {HKDF_PRESETS.map((preset) => (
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

        {/* Inputs Grid */}
        <div className="grid gap-3 lg:grid-cols-3">
          {/* IKM */}
          <div className="space-y-2 rounded-xl border border-slate-800/90 bg-slate-950/60 p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <span className="font-mono text-xs font-semibold text-sky-300">IKM</span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                  {ikmBytes.length} B
                </span>
              </div>
              <div className="inline-flex rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-[10.5px]">
                <button
                  type="button"
                  onClick={() => switchFieldMode('ikm', 'utf8')}
                  className={`rounded px-2 py-0.5 ${
                    ikmMode === 'utf8' ? 'bg-sky-500/25 text-sky-100' : 'text-slate-400'
                  }`}
                >
                  UTF-8
                </button>
                <button
                  type="button"
                  onClick={() => switchFieldMode('ikm', 'hex')}
                  className={`rounded px-2 py-0.5 font-mono ${
                    ikmMode === 'hex' ? 'bg-sky-500/25 text-sky-100' : 'text-slate-400'
                  }`}
                >
                  Hex
                </button>
              </div>
            </div>
            <textarea
              rows={2}
              value={ikmMode === 'utf8' ? ikmUtf8 : ikmHex}
              onChange={(e) =>
                ikmMode === 'utf8' ? setIkmUtf8(e.target.value) : setIkmHex(e.target.value)
              }
              placeholder="Input Keying Material (raw secret)..."
              className="w-full rounded-lg border border-slate-700/80 bg-slate-900/90 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-sky-400 focus:outline-none"
            />
            {ikmError && <p className="font-mono text-[11px] text-rose-300">{ikmError}</p>}
          </div>

          {/* Salt */}
          <div className="space-y-2 rounded-xl border border-slate-800/90 bg-slate-950/60 p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <span className="font-mono text-xs font-semibold text-indigo-300">Salt</span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                  {saltBytes.length === 0 ? 'empty → 32×0x00' : `${saltBytes.length} B`}
                </span>
              </div>
              <div className="flex items-center gap-1">
                {saltBytes.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      setSaltUtf8('');
                      setSaltHex('');
                    }}
                    className="rounded border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 hover:text-white"
                  >
                    Clear
                  </button>
                )}
                <div className="inline-flex rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-[10.5px]">
                  <button
                    type="button"
                    onClick={() => switchFieldMode('salt', 'utf8')}
                    className={`rounded px-2 py-0.5 ${
                      saltMode === 'utf8' ? 'bg-indigo-500/25 text-indigo-100' : 'text-slate-400'
                    }`}
                  >
                    UTF-8
                  </button>
                  <button
                    type="button"
                    onClick={() => switchFieldMode('salt', 'hex')}
                    className={`rounded px-2 py-0.5 font-mono ${
                      saltMode === 'hex' ? 'bg-indigo-500/25 text-indigo-100' : 'text-slate-400'
                    }`}
                  >
                    Hex
                  </button>
                </div>
              </div>
            </div>
            <textarea
              rows={2}
              value={saltMode === 'utf8' ? saltUtf8 : saltHex}
              onChange={(e) =>
                saltMode === 'utf8' ? setSaltUtf8(e.target.value) : setSaltHex(e.target.value)
              }
              placeholder="Optional non-secret salt (leave empty for 32 zero bytes)..."
              className="w-full rounded-lg border border-slate-700/80 bg-slate-900/90 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-400 focus:outline-none"
            />
            {saltError && <p className="font-mono text-[11px] text-rose-300">{saltError}</p>}
          </div>

          {/* Info */}
          <div className="space-y-2 rounded-xl border border-slate-800/90 bg-slate-950/60 p-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5">
                <span className="font-mono text-xs font-semibold text-amber-300">Info</span>
                <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                  {infoBytes.length} B
                </span>
              </div>
              <div className="inline-flex rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-[10.5px]">
                <button
                  type="button"
                  onClick={() => switchFieldMode('info', 'utf8')}
                  className={`rounded px-2 py-0.5 ${
                    infoMode === 'utf8' ? 'bg-amber-500/25 text-amber-100' : 'text-slate-400'
                  }`}
                >
                  UTF-8
                </button>
                <button
                  type="button"
                  onClick={() => switchFieldMode('info', 'hex')}
                  className={`rounded px-2 py-0.5 font-mono ${
                    infoMode === 'hex' ? 'bg-amber-500/25 text-amber-100' : 'text-slate-400'
                  }`}
                >
                  Hex
                </button>
              </div>
            </div>
            <textarea
              rows={2}
              value={infoMode === 'utf8' ? infoUtf8 : infoHex}
              onChange={(e) =>
                infoMode === 'utf8' ? setInfoUtf8(e.target.value) : setInfoHex(e.target.value)
              }
              placeholder="Optional context label (e.g. tls13 key)..."
              className="w-full rounded-lg border border-slate-700/80 bg-slate-900/90 px-2.5 py-1.5 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-amber-400 focus:outline-none"
            />
            {infoError && <p className="font-mono text-[11px] text-rose-300">{infoError}</p>}
          </div>
        </div>

        {/* Output Length L Slider */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800/90 bg-slate-950/60 px-4 py-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-emerald-300">
              Output Keying Material Length (<code className="font-mono">L</code>):
            </span>
            <input
              type="number"
              min={1}
              max={256}
              value={okmLen}
              onChange={(e) => setOkmLen(clampLength(e.target.value, okmLen))}
              className="w-20 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-xs text-white focus:border-emerald-400 focus:outline-none"
            />
            <span className="font-mono text-[11px] text-slate-400">
              bytes ({okmLen * 8} bits → N = ⌈{okmLen} / 32⌉ = {Math.ceil(okmLen / 32)} HMAC{' '}
              {Math.ceil(okmLen / 32) === 1 ? 'block' : 'blocks'})
            </span>
          </div>
          <input
            type="range"
            min={1}
            max={160}
            value={Math.min(160, okmLen)}
            onChange={(e) => setOkmLen(Number.parseInt(e.target.value, 10))}
            className="w-full max-w-xs accent-emerald-400"
          />
        </div>

        {/* Live Outputs: PRK + OKM with ByteDiffGrid */}
        {traceA && (
          <div className="space-y-3">
            <div className="rounded-xl border border-indigo-500/35 bg-indigo-950/15 p-3.5">
              <ByteDiffGrid
                bytesA={traceA.prk_bytes}
                bytesB={traceB?.prk_bytes ?? null}
                defaultDisplay="b"
                getCellRole={() => 'indigo'}
                label={
                  <span className="text-indigo-200">
                    Extract Output: <Term id="prk">PRK</Term> (32 B)
                  </span>
                }
                headerRight={
                  <button
                    type="button"
                    onClick={() => copyHex('prk', traceA.prk_hex)}
                    className="rounded border border-indigo-500/40 bg-indigo-500/15 px-2 py-0.5 font-mono text-[10.5px] text-indigo-100 hover:bg-indigo-500/30"
                  >
                    {copiedKey === 'prk' ? 'Copied!' : 'Copy PRK'}
                  </button>
                }
              />
            </div>

            <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/15 p-3.5">
              <ByteDiffGrid
                bytesA={traceA.okm_bytes}
                bytesB={traceB?.okm_bytes ?? null}
                defaultDisplay="b"
                getCellRole={() => 'emerald'}
                label={
                  <span className="text-emerald-200">
                    Expand Output: <Term id="okm">OKM</Term> ({traceA.requested_len} B)
                  </span>
                }
                headerRight={
                  <button
                    type="button"
                    onClick={() => copyHex('okm', traceA.okm_hex)}
                    className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10.5px] text-emerald-100 hover:bg-emerald-500/30"
                  >
                    {copiedKey === 'okm' ? 'Copied!' : 'Copy OKM'}
                  </button>
                }
              />
            </div>
          </div>
        )}

        {/* Differential Multi-Bit Flip Mode */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-slate-300">
              <strong>Differential Mode:</strong> Flip bit(s) in{' '}
              <code className="font-mono text-amber-300">info</code> to prove{' '}
              <code className="font-mono">PRK</code> stays 0% changed while{' '}
              <code className="font-mono">OKM</code> completely avalanches!
            </span>
            <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-[11px]">
              {(['info', 'ikm', 'salt'] as const).map((target) => (
                <button
                  key={target}
                  type="button"
                  onClick={() => {
                    setFlipTarget(target);
                    setFlippedBits(new Set());
                  }}
                  className={`rounded-md px-2.5 py-1 font-mono uppercase transition ${
                    flipTarget === target
                      ? 'bg-amber-500/25 text-amber-100'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Flip {target}
                </button>
              ))}
            </div>
          </div>

          <BitFlipGrid
            bytes={flipBuffer}
            flippedBits={flippedBits}
            onToggleBit={toggleBit}
            onClearFlips={() => setFlippedBits(new Set())}
            onStepSingleBit={stepSingleBit}
            label={`Target Buffer: ${flipTarget.toUpperCase()} Bits`}
          />
        </div>
      </section>

      {/* Differential Propagation Tracker */}
      {propagationStages && <AvalancheFlowBar stages={propagationStages} />}

      {traceA && (
        <>
          {/* STAGE 1: Input Roles & Salt Normalization */}
          <section
            id="hkdf-stage-1"
            className="scroll-mt-24 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/55 p-5"
          >
            <div className="flex items-center gap-2.5">
              <span className="rounded border border-sky-500/40 bg-sky-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-sky-200">
                Stage 1
              </span>
              <h3 className="text-base font-semibold text-white">
                Input Separation &amp; Salt Normalization
              </h3>
            </div>

            <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4 text-xs">
              <div className="rounded-xl border border-sky-500/35 bg-sky-950/20 p-3.5 space-y-1.5">
                <div className="flex items-center justify-between font-mono text-[11px] text-sky-200">
                  <Term id="ikm">IKM (Secret)</Term>
                  <span>{traceA.ikm_bytes.length} B</span>
                </div>
                <p className="text-[11px] text-slate-400">
                  Raw secret material (e.g. DH or ML-KEM shared secret). Passed as the{' '}
                  <strong>message</strong> to Extract.
                </p>
                <div className="truncate font-mono text-[11px] text-sky-300">
                  {traceA.ikm_hex || '(empty)'}
                </div>
              </div>

              <div className="rounded-xl border border-indigo-500/35 bg-indigo-950/20 p-3.5 space-y-1.5">
                <div className="flex items-center justify-between font-mono text-[11px] text-indigo-200">
                  <Term id="salt">Effective Salt</Term>
                  <span>{traceA.effective_salt_bytes.length} B</span>
                </div>
                <p className="text-[11px] text-slate-400">
                  {traceA.salt_was_empty ? (
                    <span className="text-amber-200">
                      Empty salt supplied → substituted with 32 zero bytes (0x00 × 32).
                    </span>
                  ) : (
                    <>
                      Non-secret randomizer passed as the <strong>HMAC key</strong> in Extract.
                    </>
                  )}
                </p>
                <div className="truncate font-mono text-[11px] text-indigo-300">
                  {traceA.effective_salt_hex}
                </div>
              </div>

              <div className="rounded-xl border border-amber-500/35 bg-amber-950/20 p-3.5 space-y-1.5">
                <div className="flex items-center justify-between font-mono text-[11px] text-amber-200">
                  <Term id="info">Context Info</Term>
                  <span>{traceA.info_bytes.length} B</span>
                </div>
                <p className="text-[11px] text-slate-400">
                  Application / protocol binding label mixed into every Expand block{' '}
                  <code className="font-mono">T(i)</code>.
                </p>
                <div className="truncate font-mono text-[11px] text-amber-300">
                  {traceA.info_hex || '(empty — 0 bytes)'}
                </div>
              </div>

              <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-3.5 space-y-1.5">
                <div className="flex items-center justify-between font-mono text-[11px] text-emerald-200">
                  <span>Length L &amp; Blocks</span>
                  <span>N = {traceA.block_count}</span>
                </div>
                <p className="text-[11px] text-slate-400">
                  Requires <code className="font-mono">N = ⌈L / 32⌉</code> iterations (max 255 × 32
                  = 8,160 B due to 1-byte counter).
                </p>
                <div className="font-mono text-[11px] text-emerald-300">
                  L = {traceA.requested_len} B ({traceA.requested_len * 8} bits)
                </div>
              </div>
            </div>

            <ExplainPanel
              title="Why does HKDF put salt in the HMAC key slot and IKM in the message slot?"
              specRef="RFC 5869 §2.2 & §3.1"
              specUrl={RFC_5869_URL}
            >
              <p>
                At first glance, <code className="font-mono">HMAC(key = salt, msg = IKM)</code>{' '}
                looks backwards — isn’t <code className="font-mono">IKM</code> the secret? RFC 5869
                does this deliberately: in cryptographic randomness extraction,{' '}
                <code className="font-mono">salt</code> indexes a family of hash functions, and
                evaluating that keyed extractor on a high-entropy (even non-uniform) input{' '}
                <code className="font-mono">IKM</code> outputs a nearly uniform pseudorandom key{' '}
                <code className="font-mono">PRK</code>.
              </p>
              <p>
                Using <code className="font-mono">salt</code> as the HMAC key also avoids hashing
                down arbitrarily long <code className="font-mono">IKM</code> via HMAC’s key-length
                branch when <code className="font-mono">|IKM| &gt; 64</code> B; instead,{' '}
                <code className="font-mono">IKM</code> streams directly through SHA-256’s inner
                pass.
              </p>
            </ExplainPanel>
          </section>

          {/* STAGE 2: HKDF-Extract */}
          <section
            id="hkdf-stage-2"
            className="scroll-mt-24 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/55 p-5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <span className="rounded border border-indigo-500/40 bg-indigo-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-indigo-200">
                  Stage 2
                </span>
                <h3 className="text-base font-semibold text-white">
                  HKDF-Extract —{' '}
                  <code className="font-mono text-indigo-300">PRK = HMAC-SHA256(salt, IKM)</code>
                </h3>
              </div>
            </div>

            <SubBlockCard
              protocolCode="1.2"
              protocolName="HMAC-SHA256"
              accent="indigo"
              title="Extract: Entropy Concentration"
              formula={
                <>
                  Key = Effective Salt ({traceA.effective_salt_bytes.length} B) · Message = IKM (
                  {traceA.ikm_bytes.length} B) → 32-byte PRK
                </>
              }
              actionLabel={
                extractDiffBits > 0
                  ? `Inspect Extract in HMAC (with Δ ${extractDiffBits} b)`
                  : 'Inspect Extract in HMAC-SHA256'
              }
              onInspect={() =>
                drillIntoHmac(
                  'HKDF-Extract: HMAC-SHA256(salt, IKM)',
                  traceA.effective_salt_bytes,
                  traceA.ikm_bytes,
                  traceB?.effective_salt_bytes ?? null,
                  traceB?.ikm_bytes ?? null,
                )
              }
            >
              <ByteDiffGrid
                bytesA={traceA.prk_bytes}
                bytesB={traceB?.prk_bytes ?? null}
                defaultDisplay="b"
                getCellRole={() => 'indigo'}
                label={
                  <span className="text-indigo-200">
                    Pseudorandom Key <code className="font-mono">PRK</code> (32 bytes)
                  </span>
                }
              />
            </SubBlockCard>

            <ExplainPanel
              title="Why separate Extract from Expand?"
              specRef="RFC 5869 §2.2 & §3.3"
              specUrl={RFC_5869_URL}
              rustCode={HKDF_EXTRACT_RUST_SNIPPET}
              rustSourcePath="crates/crypto-core/src/hkdf.rs"
            >
              <p>
                A raw Diffie–Hellman shared secret{' '}
                <code className="font-mono">
                  g<sup>ab</sup> mod p
                </code>{' '}
                or elliptic-curve x-coordinate has high entropy overall, yet its bit distribution is
                not uniformly random (for example, certain bits are biased or algebraically
                structured). Symmetric ciphers like AES-GCM require uniformly random bits.
              </p>
              <p>
                <strong>HKDF-Extract</strong> distills that raw secret into a single uniform 256-bit{' '}
                <code className="font-mono">PRK</code>. Once extracted, protocols like TLS 1.3 can
                call <strong>HKDF-Expand</strong> multiple times with different{' '}
                <code className="font-mono">info</code> labels to derive independent client/server
                encryption keys, IVs, and exporter secrets without re-extracting.
              </p>
            </ExplainPanel>
          </section>

          {/* Standalone Expand Block Chain Selector directly above Stage 3 */}
          <section className="rounded-2xl border border-slate-800/90 bg-slate-900/50 p-4 space-y-3">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <div className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                HKDF-Expand Chain ({traceA.block_count}{' '}
                {traceA.block_count === 1 ? 'Block' : 'Blocks'}) — Select Block{' '}
                <code className="font-mono text-emerald-300">T(i)</code> to Inspect Below
              </div>
              <span className="font-mono text-[11px] text-slate-400">
                T(0) = ∅ → T(1) → … → T({traceA.block_count}) → OKM[0..{traceA.requested_len}]
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-2 font-mono text-[11px] text-slate-400">
                T(0) = ∅ (0 B)
              </div>
              {traceA.blocks.map((blk, idx) => {
                const isSelected = idx === selectedBlockIdx;
                const blkB = traceB?.blocks[idx];
                const changedBits = blkB
                  ? countDiffBitsBytes(blk.output_block_bytes, blkB.output_block_bytes)
                  : null;
                return (
                  <div key={blk.counter} className="inline-flex items-center gap-2">
                    <span className="font-mono text-slate-600">→</span>
                    <button
                      type="button"
                      onClick={() => setSelectedBlockIdx(idx)}
                      className={`rounded-xl border px-3 py-2 text-left font-mono text-xs transition ${
                        isSelected
                          ? 'border-emerald-400 bg-emerald-500/20 text-white ring-1 ring-emerald-400/50'
                          : 'border-slate-800 bg-slate-950/75 text-slate-300 hover:border-emerald-500/50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-emerald-300">T({blk.counter})</span>
                        <span className="text-[10px] text-slate-400">
                          0x{formatByteHex(blk.counter)}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[10.5px] text-slate-400">
                        {blk.used_bytes === 32 ? '32 B kept' : `${blk.used_bytes} / 32 B kept`}
                      </div>
                      {changedBits !== null && (
                        <div className="mt-0.5 text-[10px] text-amber-300">
                          Δ {changedBits}/256 b
                        </div>
                      )}
                    </button>
                  </div>
                );
              })}
            </div>
          </section>

          {/* STAGE 3: HKDF-Expand (Active Selected Block T(i)) */}
          {activeBlock && (
            <section
              id="hkdf-stage-3"
              className="scroll-mt-24 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/55 p-5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <span className="rounded border border-emerald-500/40 bg-emerald-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-200">
                    Stage 3
                  </span>
                  <h3 className="text-base font-semibold text-white">
                    HKDF-Expand — Block{' '}
                    <code className="font-mono text-emerald-300">T({activeBlock.counter})</code> of{' '}
                    {traceA.block_count}
                  </h3>
                </div>
              </div>

              {/* Segmented HMAC Message Composition */}
              <div className="grid gap-2 md:grid-cols-[1fr_auto_1fr_auto_auto] items-stretch text-xs">
                <div className="rounded-xl border border-indigo-500/35 bg-indigo-950/20 p-3 space-y-1">
                  <div className="flex items-center justify-between font-mono text-[11px] text-indigo-200">
                    <span>Prev Block T({activeBlock.counter - 1})</span>
                    <span>{activeBlock.prev_block_bytes.length} B</span>
                  </div>
                  <div className="font-mono text-[11px] break-all text-slate-300">
                    {activeBlock.prev_block_bytes.length === 0
                      ? '∅ (empty for first block T(1))'
                      : `${activeBlock.prev_block_hex.slice(0, 24)}…${activeBlock.prev_block_hex.slice(-12)}`}
                  </div>
                </div>

                <div className="flex items-center justify-center font-mono text-base font-bold text-slate-500">
                  ‖
                </div>

                <div className="rounded-xl border border-amber-500/35 bg-amber-950/20 p-3 space-y-1">
                  <div className="flex items-center justify-between font-mono text-[11px] text-amber-200">
                    <span>Context info</span>
                    <span>{traceA.info_bytes.length} B</span>
                  </div>
                  <div className="font-mono text-[11px] break-all text-slate-300">
                    {traceA.info_hex.length === 0
                      ? '(empty — 0 bytes)'
                      : traceA.info_hex.length > 40
                        ? `${traceA.info_hex.slice(0, 28)}…${traceA.info_hex.slice(-12)}`
                        : traceA.info_hex}
                  </div>
                </div>

                <div className="flex items-center justify-center font-mono text-base font-bold text-slate-500">
                  ‖
                </div>

                <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/25 p-3 space-y-1 min-w-[110px]">
                  <div className="font-mono text-[11px] text-emerald-200">Counter</div>
                  <div className="font-mono text-sm font-bold text-emerald-300">
                    0x{formatByteHex(activeBlock.counter)}
                  </div>
                  <div className="font-mono text-[10px] text-slate-400">1 byte</div>
                </div>
              </div>

              {/* Clickable Embedded HMAC-SHA256 Sub-Block */}
              <SubBlockCard
                protocolCode="1.2"
                protocolName="HMAC-SHA256"
                accent="emerald"
                title={<>Expand Iteration T({activeBlock.counter})</>}
                formula={
                  <>
                    HMAC-SHA256(key = PRK [32 B], msg = T({activeBlock.counter - 1}) ‖ info ‖ 0x
                    {formatByteHex(activeBlock.counter)} [{activeBlock.hmac_input_bytes.length} B])
                  </>
                }
                actionLabel={
                  expandDiffBits > 0
                    ? `Inspect T(${activeBlock.counter}) in HMAC (with Δ ${expandDiffBits} b)`
                    : `Inspect T(${activeBlock.counter}) in HMAC-SHA256`
                }
                onInspect={() =>
                  drillIntoHmac(
                    `HKDF-Expand T(${activeBlock.counter}): HMAC-SHA256(PRK, T(${activeBlock.counter - 1}) ‖ info ‖ 0x${formatByteHex(activeBlock.counter)})`,
                    traceA.prk_bytes,
                    activeBlock.hmac_input_bytes,
                    traceB?.prk_bytes ?? null,
                    activeBlockB?.hmac_input_bytes ?? null,
                  )
                }
              >
                <ByteDiffGrid
                  bytesA={activeBlock.output_block_bytes}
                  bytesB={activeBlockB?.output_block_bytes ?? null}
                  defaultDisplay="b"
                  getCellRole={(idx): ByteCellRole =>
                    idx < activeBlock.used_bytes ? 'emerald' : 'truncated'
                  }
                  label={
                    <span className="text-emerald-200">
                      Output Block T({activeBlock.counter}) (32 bytes ·{' '}
                      {activeBlock.used_bytes === 32
                        ? 'all 32 B kept'
                        : `${activeBlock.used_bytes} B kept, ${32 - activeBlock.used_bytes} B truncated`}
                      )
                    </span>
                  }
                />
              </SubBlockCard>

              <ExplainPanel
                title="Why HKDF-Expand chains T(i−1), uses a 1-byte counter, and is NOT a password hash"
                specRef="RFC 5869 §2.3"
                specUrl={RFC_5869_URL}
                rustCode={HKDF_EXPAND_RUST_SNIPPET}
                rustSourcePath="crates/crypto-core/src/hkdf.rs"
              >
                <p>
                  <strong>Counter Limit (L ≤ 8,160 B):</strong> The counter is encoded as a single
                  octet <code className="font-mono">0x01..0xFF</code>, capping SHA-256 expansion at{' '}
                  <code className="font-mono">255 × 32 = 8,160</code> bytes. Feeding{' '}
                  <code className="font-mono">T(i−1)</code> into block{' '}
                  <code className="font-mono">T(i)</code> chains the expansion in feedback mode,
                  while repeating <code className="font-mono">info</code> and incrementing the
                  counter guarantees every block has a distinct input even when{' '}
                  <code className="font-mono">info</code> is empty.
                </p>
                <p>
                  <strong>Security Warning — Not for Human Passwords:</strong> HKDF is intentionally{' '}
                  <em>fast</em> (microseconds) because it assumes{' '}
                  <code className="font-mono">IKM</code> already contains high cryptographic entropy
                  (such as a key exchange secret). Never feed low-entropy user passwords into HKDF —
                  use a memory-hard password KDF like <strong>Argon2id</strong> or{' '}
                  <strong>scrypt</strong> instead.
                </p>
              </ExplainPanel>
            </section>
          )}

          {/* Final Output OKM Banner (below Stage 3 for uniform Stage card endings) */}
          <section className="rounded-2xl border border-emerald-500/35 bg-emerald-950/20 px-5 py-4 text-xs space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-emerald-200">
                Final Output: Concatenate &amp; Truncate → <code className="font-mono">OKM</code> (
                {traceA.requested_len} bytes / {traceA.requested_len * 8} bits)
              </span>
              <span className="font-mono text-[11px] text-slate-400">
                ({traceA.blocks.map((b) => `T(${b.counter})`).join(' ‖ ')})[0..
                {traceA.requested_len}]
              </span>
            </div>

            <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
              {traceA.blocks.map((blk, idx) => {
                const sliceHex = blk.output_block_hex.slice(0, blk.used_bytes * 2);
                const color = BLOCK_SLICE_COLORS[idx % BLOCK_SLICE_COLORS.length];
                return (
                  <button
                    key={blk.counter}
                    type="button"
                    onClick={() => setSelectedBlockIdx(idx)}
                    className={`rounded-lg border px-2.5 py-1.5 text-left transition hover:opacity-90 ${color}`}
                  >
                    <div className="text-[10px] opacity-80">
                      T({blk.counter}) · {blk.used_bytes} B
                    </div>
                    <div className="break-all">{formatHexGrouped(sliceHex)}</div>
                  </button>
                );
              })}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
