import { useEffect, useMemo, useState, type KeyboardEvent, type ReactNode } from 'react';
import { ExplainPanel } from '../../components/ui/ExplainPanel';
import { ProtocolBlueprint, type BlueprintStep } from '../../components/ui/ProtocolBlueprint';
import { Term } from '../../components/ui/Term';
import { Word32View } from '../../components/ui/Word32View';
import {
  byteToBits8,
  bytesToHex,
  countDiffBitsBytes,
  formatByteHex,
  formatHex32,
  popcount32,
  rotr32,
  shr32,
  xorU32,
} from '../../lib/bits';
import {
  computeSha256Trace,
  decodeHexBytes,
  flipBitInBytes,
  type Sha256Trace,
} from '../../lib/wasm';
import { PROTOCOL_BY_ID } from '../registry';
import { MerkleDamgardChain } from './MerkleDamgardChain';
import { SubOpInspector, type InspectableSubOp } from './SubOpInspector';
import {
  COMPRESS_RUST_SNIPPET,
  FEED_FORWARD_RUST_SNIPPET,
  FIPS_180_4_PDF_URL,
  FIRST_64_PRIMES,
  PAD_RUST_SNIPPET,
  SCHEDULE_RUST_SNIPPET,
  SHA256_PRESETS,
} from './snippets';

interface Sha256ViewProps {
  params: Record<string, string>;
  onUpdateParams: (patch: Record<string, string | null>) => void;
}

type InputMode = 'utf8' | 'hex';
type MixerFocus = 'all' | 't1' | 't2' | 'shift';

const REGISTER_NAMES = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'] as const;
const T1_INPUT_REGS = new Set([4, 5, 6, 7]); // e, f, g, h
const T2_INPUT_REGS = new Set([0, 1, 2]); // a, b, c
const BYTES_PER_BIT_PAGE = 16;

const SHA256_BLUEPRINT_STEPS: BlueprintStep[] = [
  {
    id: 'stage-1',
    badge: 'Stage 1 · Outer',
    title: 'Padding & 64B Slicing',
    io: 'M → N × 64-byte blocks',
    summary: 'Pads the whole message once at the end (0x80 + zeros + 64-bit length), then slices into 64B blocks.',
    accent: 'sky',
  },
  {
    id: 'stage-2',
    badge: 'Stage 2 · Per Block',
    title: 'Message Schedule',
    io: '16 words → 64 words (W₀..W₆₃)',
    summary: 'Stretches each block’s 16 words into 64 interdependent words via σ₀ and σ₁ rotations.',
    accent: 'indigo',
  },
  {
    id: 'stage-3',
    badge: 'Stage 3 · Per Block',
    title: '64-Round Compression',
    io: 'Hⁱ⁻¹ + W₀..W₆₃ → [a₆₃..h₆₃]',
    summary: 'Scrambles 8 working registers (a..h) across 64 rounds using Ch, Maj, Σ₀, Σ₁, and primes Kₜ.',
    accent: 'amber',
  },
  {
    id: 'stage-4',
    badge: 'Stage 4 · Per Block',
    title: 'Davies–Meyer Feed-Forward',
    io: 'Hⁱ⁻¹ ⊞ [a₆₃..h₆₃] → Hⁱ',
    summary: 'Adds the block’s starting state back in to prevent backward inversion; chains Hⁱ into the next block.',
    accent: 'emerald',
  },
];

function clampInt(raw: string | undefined, fallback: number, min: number, max: number): number {
  if (raw === undefined) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (Number.isNaN(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}

function printableAscii(byte: number): string | null {
  if (byte >= 0x20 && byte <= 0x7e) {
    return String.fromCharCode(byte);
  }
  return null;
}

export function Sha256View({ params, onUpdateParams }: Sha256ViewProps) {
  const protocolMeta = PROTOCOL_BY_ID.get('sha256');
  const initialMode: InputMode = params.mode === 'hex' ? 'hex' : 'utf8';
  const [mode, setMode] = useState<InputMode>(initialMode);
  const [utf8Input, setUtf8Input] = useState<string>(() =>
    params.msg !== undefined ? params.msg : 'abc',
  );
  const [hexInput, setHexInput] = useState<string>(() =>
    params.hex !== undefined ? params.hex : '616263',
  );
  const [hexError, setHexError] = useState<string | null>(null);

  const [flipBit, setFlipBit] = useState<number | null>(() => {
    if (params.flip === undefined) return null;
    const bit = Number.parseInt(params.flip, 10);
    return Number.isNaN(bit) || bit < 0 ? null : bit;
  });
  const [bytePage, setBytePage] = useState<number>(0);

  const [selectedBlock, setSelectedBlock] = useState<number>(() =>
    clampInt(params.block, 0, 0, 64),
  );
  const [selectedWord, setSelectedWord] = useState<number>(() =>
    clampInt(params.word, 16, 0, 63),
  );
  const [selectedRound, setSelectedRound] = useState<number>(() =>
    clampInt(params.round, 0, 0, 63),
  );

  const [isPlaying, setIsPlaying] = useState(false);
  const [playSpeedMs, setPlaySpeedMs] = useState<number>(450);
  const [mixerFocus, setMixerFocus] = useState<MixerFocus>('all');
  const [inspectedSubOp, setInspectedSubOp] = useState<InspectableSubOp | null>(null);
  const [pulseHandoff, setPulseHandoff] = useState(false);
  const [copiedDigest, setCopiedDigest] = useState(false);

  const [inputBytes, setInputBytes] = useState<Uint8Array>(() =>
    new TextEncoder().encode('abc'),
  );
  const [traceA, setTraceA] = useState<Sha256Trace | null>(null);
  const [traceB, setTraceB] = useState<Sha256Trace | null>(null);

  // Sync incoming drill-down params when a parent protocol pushes new parameters
  useEffect(() => {
    if (params.mode === 'hex' && params.hex !== undefined) {
      setMode('hex');
      setHexInput(params.hex);
    } else if (params.mode === 'utf8' && params.msg !== undefined) {
      setMode('utf8');
      setUtf8Input(params.msg);
    }
  }, [params.mode, params.hex, params.msg]);

  // Decode current input into raw bytes
  useEffect(() => {
    let active = true;
    if (mode === 'utf8') {
      const encoded = new TextEncoder().encode(utf8Input);
      setHexError(null);
      setInputBytes(encoded);
    } else {
      decodeHexBytes(hexInput)
        .then((decoded) => {
          if (!active) return;
          setHexError(null);
          setInputBytes(decoded);
        })
        .catch((err: unknown) => {
          if (!active) return;
          setHexError(err instanceof Error ? err.message : String(err));
        });
    }
    return () => {
      active = false;
    };
  }, [mode, utf8Input, hexInput]);

  // Clamp flipBit and bytePage when input length changes
  const totalInputBits = inputBytes.length * 8;
  const totalBytePages = Math.max(1, Math.ceil(inputBytes.length / BYTES_PER_BIT_PAGE));

  useEffect(() => {
    if (flipBit !== null && totalInputBits === 0) {
      setFlipBit(null);
    } else if (flipBit !== null && flipBit >= totalInputBits) {
      setFlipBit(totalInputBits - 1);
    }
  }, [flipBit, totalInputBits]);

  useEffect(() => {
    if (bytePage >= totalBytePages) {
      setBytePage(totalBytePages - 1);
    }
  }, [bytePage, totalBytePages]);

  // Keep the active flipped bit visible in the paginated byte strip
  useEffect(() => {
    if (flipBit !== null) {
      const targetPage = Math.floor(Math.floor(flipBit / 8) / BYTES_PER_BIT_PAGE);
      setBytePage(targetPage);
    }
  }, [flipBit]);

  // Execute Rust WASM SHA-256 tracer (and differential shadow trace when flipBit is active)
  useEffect(() => {
    let active = true;
    (async () => {
      const primary = await computeSha256Trace(inputBytes);
      let secondary: Sha256Trace | null = null;
      if (flipBit !== null && flipBit < inputBytes.length * 8) {
        const modified = await flipBitInBytes(inputBytes, flipBit);
        secondary = await computeSha256Trace(modified);
      }
      if (!active) return;
      setTraceA(primary);
      setTraceB(secondary);
    })();
    return () => {
      active = false;
    };
  }, [inputBytes, flipBit]);

  // Clamp selected block index when block count changes
  useEffect(() => {
    if (traceA && selectedBlock >= traceA.blocks.length) {
      setSelectedBlock(Math.max(0, traceA.blocks.length - 1));
    }
  }, [traceA, selectedBlock]);

  // Sync URL hash parameters cleanly for shareable lecture links
  useEffect(() => {
    onUpdateParams({
      mode,
      msg: mode === 'utf8' ? utf8Input : null,
      hex: mode === 'hex' ? hexInput : null,
      flip: flipBit !== null ? String(flipBit) : null,
      block: selectedBlock > 0 ? String(selectedBlock) : null,
      round: selectedRound > 0 ? String(selectedRound) : null,
      word: selectedWord !== 16 ? String(selectedWord) : null,
    });
  }, [mode, utf8Input, hexInput, flipBit, selectedBlock, selectedRound, selectedWord, onUpdateParams]);

  // Round playback timer
  useEffect(() => {
    if (!isPlaying) return;
    const timer = window.setInterval(() => {
      setSelectedRound((prev) => {
        if (prev >= 63) {
          setIsPlaying(false);
          return 63;
        }
        return prev + 1;
      });
    }, playSpeedMs);
    return () => window.clearInterval(timer);
  }, [isPlaying, playSpeedMs]);

  const switchMode = (nextMode: InputMode) => {
    if (nextMode === mode) return;
    if (nextMode === 'hex') {
      setHexInput(bytesToHex(inputBytes));
      setHexError(null);
    }
    setMode(nextMode);
  };

  const applyPreset = (presetMode: InputMode, value: string) => {
    setIsPlaying(false);
    setMode(presetMode);
    if (presetMode === 'utf8') {
      setUtf8Input(value);
    } else {
      setHexInput(value);
    }
    setSelectedBlock(0);
    setBytePage(0);
  };

  const toggleAvalanche = () => {
    if (flipBit !== null) {
      setFlipBit(null);
      return;
    }
    if (totalInputBits === 0) {
      setMode('utf8');
      setUtf8Input('abc');
      setFlipBit(0);
      return;
    }
    setFlipBit(bytePage * BYTES_PER_BIT_PAGE * 8);
  };

  const stepFlipBit = (delta: number) => {
    if (totalInputBits === 0) return;
    setFlipBit((prev) => {
      const base = prev ?? 0;
      return (base + delta + totalInputBits) % totalInputBits;
    });
  };

  const handleBitPanelKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) {
      return;
    }
    if (e.key === 'ArrowLeft') {
      e.preventDefault();
      if (flipBit !== null) {
        stepFlipBit(-1);
      } else if (bytePage > 0) {
        setBytePage((p) => p - 1);
      }
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      if (flipBit !== null) {
        stepFlipBit(1);
      } else if (bytePage < totalBytePages - 1) {
        setBytePage((p) => p + 1);
      }
    }
  };

  const followHandoffToBlock = (nextBlockIndex: number) => {
    setIsPlaying(false);
    setSelectedBlock(nextBlockIndex);
    setSelectedRound(0);
    setPulseHandoff(true);
    setTimeout(() => setPulseHandoff(false), 1800);
    document.getElementById('block-chain')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const jumpToScheduleWord = (wordIndex: number) => {
    setSelectedWord(wordIndex);
    document.getElementById('stage-2')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const toggleSubOp = (op: InspectableSubOp) => {
    setInspectedSubOp((prev) => (prev === op ? null : op));
  };

  const blockA = traceA?.blocks[selectedBlock] ?? null;
  const blockB = traceB?.blocks[selectedBlock] ?? null;
  const roundA = blockA?.rounds[selectedRound] ?? null;
  const roundB = blockB?.rounds[selectedRound] ?? null;
  const wordTraceA = blockA?.schedule[selectedWord] ?? null;
  const wordTraceB = blockB?.schedule[selectedWord] ?? null;

  const roundAvalancheCounts = useMemo(() => {
    if (!blockA || !blockB) return null;
    return blockA.rounds.map((rA, idx) => {
      const rB = blockB.rounds[idx];
      let bits = 0;
      for (let i = 0; i < 8; i += 1) {
        bits += popcount32(xorU32(rA.output_state[i], rB.output_state[i]));
      }
      return bits;
    });
  }, [blockA, blockB]);

  const digestDiffBits = useMemo(() => {
    if (!traceA || !traceB) return null;
    return countDiffBitsBytes(traceA.digest_bytes, traceB.digest_bytes);
  }, [traceA, traceB]);

  const copyDigest = async () => {
    if (!traceA) return;
    await navigator.clipboard.writeText(traceA.digest_hex);
    setCopiedDigest(true);
    setTimeout(() => setCopiedDigest(false), 1500);
  };

  const scheduleAncestors = useMemo(() => {
    if (selectedWord < 16) return null;
    return {
      t16: selectedWord - 16,
      t15: selectedWord - 15,
      t7: selectedWord - 7,
      t2: selectedWord - 2,
    };
  }, [selectedWord]);

  if (!traceA || !blockA || !roundA || !wordTraceA) {
    return (
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-8 text-center font-mono text-xs text-slate-400">
        Initializing Rust WebAssembly SHA-256 tracer...
      </div>
    );
  }

  const paddingStartOffset = selectedBlock * 64;
  const msgLen = traceA.padding.message_len;
  const totalPadded = traceA.padding.total_padded_bytes;
  const flippedByteIndex = flipBit !== null ? Math.floor(flipBit / 8) : null;
  const isFinalBlock = selectedBlock === traceA.blocks.length - 1;

  const pageByteStart = bytePage * BYTES_PER_BIT_PAGE;
  const pageByteEnd = Math.min(inputBytes.length, pageByteStart + BYTES_PER_BIT_PAGE);

  return (
    <div className="space-y-8">
      {/* Top Interactive Calculator & Avalanche Bar */}
      <section className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-xl">
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded bg-indigo-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-indigo-300">
                1.1
              </span>
              <h2 className="text-xl font-bold tracking-tight text-white">SHA-256</h2>
              {protocolMeta?.references?.map((ref) => (
                <a
                  key={ref.url}
                  href={ref.url}
                  target="_blank"
                  rel="noreferrer"
                  className={`rounded-md border px-2 py-0.5 font-mono text-[11px] transition ${
                    ref.kind === 'spec'
                      ? 'border-indigo-500/40 bg-indigo-500/10 text-indigo-200 hover:border-indigo-400 hover:text-white'
                      : 'border-slate-700 bg-slate-800/80 text-slate-300 hover:border-slate-500 hover:text-white'
                  }`}
                >
                  {ref.label} ↗
                </a>
              ))}
            </div>
            <p className="mt-1.5 text-xs text-slate-400">
              <Term id="merkle-damgard">Merkle–Damgård</Term> iterated hash processing 64-byte
              (512-bit) message blocks through a 64-word schedule and 64{' '}
              <Term id="davies-meyer">Davies–Meyer</Term> compression rounds.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="mr-1 text-slate-500">Presets:</span>
            {SHA256_PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                title={preset.description}
                onClick={() => applyPreset(preset.mode, preset.value)}
                className="rounded-lg border border-slate-700/80 bg-slate-800/80 px-2.5 py-1 font-mono text-[11px] text-slate-200 transition hover:border-indigo-400/60 hover:text-white"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid gap-5 lg:grid-cols-12">
          {/* Left: Reactive Input & Bit-Flip Control */}
          <div className="space-y-3 lg:col-span-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => switchMode('utf8')}
                  className={`rounded-md px-2.5 py-1 font-medium transition ${
                    mode === 'utf8'
                      ? 'bg-indigo-500/25 text-indigo-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  UTF-8 Text
                </button>
                <button
                  type="button"
                  onClick={() => switchMode('hex')}
                  className={`rounded-md px-2.5 py-1 font-mono transition ${
                    mode === 'hex'
                      ? 'bg-indigo-500/25 text-indigo-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Hex Bytes
                </button>
              </div>

              <span className="font-mono text-xs text-slate-400">
                {traceA.padding.message_len} bytes ({traceA.padding.message_bit_len} bits) →{' '}
                <span className="text-indigo-300">
                  {traceA.padding.block_count} × 64-byte{' '}
                  {traceA.padding.block_count === 1 ? 'block' : 'blocks'}
                </span>
              </span>
            </div>

            {mode === 'utf8' ? (
              <textarea
                rows={2}
                value={utf8Input}
                onChange={(e) => setUtf8Input(e.target.value)}
                placeholder="Type any UTF-8 message..."
                className="w-full resize-y rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-white outline-none transition focus:border-indigo-400"
              />
            ) : (
              <div className="space-y-1">
                <textarea
                  rows={2}
                  value={hexInput}
                  onChange={(e) => setHexInput(e.target.value)}
                  placeholder="Enter hex bytes (e.g. 61 62 63)..."
                  className={`w-full resize-y rounded-xl border bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-white outline-none transition ${
                    hexError ? 'border-rose-500' : 'border-slate-700 focus:border-indigo-400'
                  }`}
                />
                {hexError && <p className="font-mono text-xs text-rose-300">{hexError}</p>}
              </div>
            )}

            {/* 1-Bit Flip / Avalanche Controller (with pagination & keyboard arrows) */}
            <div
              tabIndex={0}
              onKeyDown={handleBitPanelKeyDown}
              className={`rounded-xl border p-3 outline-none transition focus:ring-1 focus:ring-indigo-400/60 ${
                flipBit !== null
                  ? 'border-rose-500/50 bg-rose-950/20'
                  : 'border-slate-800 bg-slate-950/70'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs">
                  <button
                    type="button"
                    onClick={toggleAvalanche}
                    className={`rounded-lg border px-3 py-1 font-medium transition ${
                      flipBit !== null
                        ? 'border-rose-400/60 bg-rose-500/25 text-rose-100'
                        : 'border-slate-700 bg-slate-800 text-slate-200 hover:border-rose-400/50 hover:text-white'
                    }`}
                  >
                    {flipBit !== null ? 'Avalanche Diff: ON' : 'Flip 1 Bit (Avalanche Diff)'}
                  </button>
                  <span className="text-slate-400">
                    Trace <Term id="avalanche">1-bit propagation</Term>
                  </span>
                </div>

                {flipBit !== null && totalInputBits > 0 && (
                  <div className="flex items-center gap-1.5 font-mono text-xs">
                    <button
                      type="button"
                      title="Previous bit (or press ←)"
                      onClick={() => stepFlipBit(-1)}
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300 hover:border-slate-500 hover:text-white"
                    >
                      ◀
                    </button>
                    <label className="inline-flex items-center gap-1 text-rose-200">
                      <span>Bit #</span>
                      <input
                        type="number"
                        min={0}
                        max={totalInputBits - 1}
                        value={flipBit}
                        onChange={(e) => {
                          const parsed = Number.parseInt(e.target.value, 10);
                          if (!Number.isNaN(parsed)) {
                            setFlipBit(Math.min(totalInputBits - 1, Math.max(0, parsed)));
                          }
                        }}
                        className="w-14 rounded border border-rose-500/40 bg-slate-950 px-1.5 py-0.5 text-center font-mono text-xs text-rose-100 outline-none focus:border-rose-400"
                      />
                      <span className="text-[10.5px] text-slate-400">/ {totalInputBits - 1}</span>
                    </label>
                    <button
                      type="button"
                      title="Next bit (or press →)"
                      onClick={() => stepFlipBit(1)}
                      className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-300 hover:border-slate-500 hover:text-white"
                    >
                      ▶
                    </button>
                  </div>
                )}
              </div>

              {inputBytes.length > 0 && (
                <div className="mt-2.5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                    <span>
                      Click any bit below to invert it{' '}
                      {flipBit !== null ? '(or use ← / → keys when focused here)' : ''}:
                    </span>

                    {totalBytePages > 1 && (
                      <div className="flex items-center gap-1.5 font-mono text-[11px]">
                        <button
                          type="button"
                          disabled={bytePage === 0}
                          onClick={() => setBytePage((p) => Math.max(0, p - 1))}
                          className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-200 transition hover:border-indigo-400 disabled:cursor-not-allowed disabled:opacity-35"
                        >
                          ◀ Prev {BYTES_PER_BIT_PAGE}B
                        </button>
                        <span className="text-slate-300">
                          B{pageByteStart}–B{pageByteEnd - 1}{' '}
                          <span className="text-slate-500">of {inputBytes.length}B</span>
                        </span>
                        <button
                          type="button"
                          disabled={bytePage >= totalBytePages - 1}
                          onClick={() => setBytePage((p) => Math.min(totalBytePages - 1, p + 1))}
                          className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 text-slate-200 transition hover:border-indigo-400 disabled:cursor-not-allowed disabled:opacity-35"
                        >
                          Next {BYTES_PER_BIT_PAGE}B ▶
                        </button>
                      </div>
                    )}
                  </div>

                  <div className="flex flex-wrap gap-1.5 pt-0.5">
                    {Array.from({ length: pageByteEnd - pageByteStart }, (_, offset) => {
                      const byteIdx = pageByteStart + offset;
                      const b = inputBytes[byteIdx];
                      const bits = byteToBits8(b);
                      const ascii = printableAscii(b);
                      return (
                        <div
                          key={byteIdx}
                          className="rounded-lg border border-slate-800 bg-slate-900/90 px-1.5 py-1"
                        >
                          <div className="mb-1 flex items-center justify-between gap-1 font-mono text-[10px] text-slate-400">
                            <span>
                              B{byteIdx} · {formatByteHex(b)}
                            </span>
                            {ascii && <span className="text-sky-300">'{ascii}'</span>}
                          </div>
                          <div className="flex gap-0.5">
                            {bits.map((bitVal, bitOffset) => {
                              const globalBit = byteIdx * 8 + bitOffset;
                              const isFlipped = flipBit === globalBit;
                              return (
                                <button
                                  key={bitOffset}
                                  type="button"
                                  title={`Flip bit #${globalBit} (byte ${byteIdx}, bit ${7 - bitOffset})`}
                                  onClick={() =>
                                    setFlipBit((prev) => (prev === globalBit ? null : globalBit))
                                  }
                                  className={`h-5 w-4 rounded font-mono text-[10px] font-semibold transition ${
                                    isFlipped
                                      ? 'bg-rose-500 text-white shadow-[0_0_8px_rgba(244,63,94,0.8)]'
                                      : bitVal === 1
                                        ? 'bg-slate-800 text-sky-200 hover:bg-slate-700'
                                        : 'bg-slate-950 text-slate-500 hover:bg-slate-800 hover:text-slate-300'
                                  }`}
                                >
                                  {isFlipped ? 1 - bitVal : bitVal}
                                </button>
                              );
                            })}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Right: Live Output Digest */}
          <div className="flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-950/90 p-4 lg:col-span-6">
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-emerald-300">
                  SHA-256 Digest (256 bits / 32 bytes)
                </span>
                <button
                  type="button"
                  onClick={copyDigest}
                  className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 font-mono text-xs text-slate-200 hover:border-slate-500 hover:text-white"
                >
                  {copiedDigest ? 'Copied!' : 'Copy Hex'}
                </button>
              </div>

              <div className="rounded-lg border border-slate-800/90 bg-slate-900/70 p-3 font-mono text-sm leading-relaxed break-all text-emerald-300">
                {traceA.digest_words.map((w, i) => (
                  <span key={i} className="mr-2 inline-block">
                    {formatHex32(w)}
                  </span>
                ))}
              </div>

              {traceB && digestDiffBits !== null && (
                <div className="space-y-2 rounded-lg border border-rose-500/40 bg-rose-950/20 p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-rose-200">
                      Modified Digest (Bit #{flipBit} inverted)
                    </span>
                    <span className="font-mono font-semibold text-rose-200">
                      {digestDiffBits} / 256 bits changed (
                      {((digestDiffBits / 256) * 100).toFixed(1)}%)
                    </span>
                  </div>

                  <div className="font-mono text-sm leading-relaxed break-all">
                    {traceB.digest_words.map((wB, wordIdx) => {
                      const hexA = formatHex32(traceA.digest_words[wordIdx]);
                      const hexB = formatHex32(wB);
                      return (
                        <span key={wordIdx} className="mr-2 inline-block">
                          {Array.from({ length: 8 }, (_, n) => (
                            <span
                              key={n}
                              className={
                                hexA[n] !== hexB[n]
                                  ? 'rounded bg-rose-500/30 px-0.5 font-bold text-rose-200'
                                  : 'text-slate-500'
                              }
                            >
                              {hexB[n]}
                            </span>
                          ))}
                        </span>
                      );
                    })}
                  </div>

                  <div className="space-y-1 pt-0.5">
                    <div className="relative h-2 w-full overflow-hidden rounded-full bg-slate-800">
                      <div
                        className="h-full rounded-full bg-rose-500 transition-all duration-200"
                        style={{ width: `${(digestDiffBits / 256) * 100}%` }}
                      />
                      <div
                        title="Ideal 50% avalanche target (128 / 256 bits)"
                        className="absolute top-0 bottom-0 left-1/2 w-0.5 bg-white/80"
                      />
                    </div>
                    <div className="flex justify-between font-mono text-[10px] text-slate-400">
                      <span>0 bits</span>
                      <span className="text-slate-300">Ideal avalanche: 128 bits (50%)</span>
                      <span>256 bits</span>
                    </div>
                  </div>
                </div>
              )}
            </div>

            <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-3 text-[11px] text-slate-400">
              <span>
                Initial IV:{' '}
                <code className="font-mono text-slate-300">
                  H<sup>0</sup> = frac(√2..√19)
                </code>
              </span>
              <span>
                Currently inspecting:{' '}
                <strong className="font-mono text-indigo-300">
                  Block {selectedBlock + 1}/{traceA.blocks.length}
                </strong>
              </span>
            </div>
          </div>
        </div>
      </section>

      {/* High-Level Protocol Blueprint / Jump-to-Stage TOC */}
      <ProtocolBlueprint steps={SHA256_BLUEPRINT_STEPS} />

      {/* STAGE 1 (OUTER): MESSAGE PADDING & 64-BYTE SLICING */}
      <section
        id="stage-1"
        className="scroll-mt-28 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded bg-sky-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-sky-300">
                Stage 1 · Whole Message
              </span>
              <h3 className="text-base font-semibold text-white">
                Message Padding &amp; 64-Byte Block Slicing (Block {selectedBlock + 1} of{' '}
                {traceA.padding.block_count})
              </h3>
            </div>
            <p className="text-xs text-slate-400">
              Pads the entire message once using <Term id="padding-10star">10* padding</Term> + a
              64-bit <Term id="big-endian">big-endian</Term> bit-length, then slices into 64-byte
              (512-bit) blocks fed into the outer Merkle–Damgård loop below.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs">
            <span className="inline-flex items-center gap-1.5 text-sky-300">
              <span className="h-2.5 w-2.5 rounded-sm bg-sky-500/50 ring-1 ring-sky-400" />
              Message ({traceA.padding.message_len}B)
            </span>
            <span className="inline-flex items-center gap-1.5 text-emerald-300">
              <span className="h-2.5 w-2.5 rounded-sm bg-emerald-500/50 ring-1 ring-emerald-400" />
              0x80 bit (1B)
            </span>
            <span className="inline-flex items-center gap-1.5 text-slate-400">
              <span className="h-2.5 w-2.5 rounded-sm bg-slate-800 ring-1 ring-slate-600" />
              Zero pad ({traceA.padding.zero_pad_bytes}B)
            </span>
            <span className="inline-flex items-center gap-1.5 text-violet-300">
              <span className="h-2.5 w-2.5 rounded-sm bg-violet-500/50 ring-1 ring-violet-400" />
              64-bit length (8B)
            </span>
          </div>
        </div>

        {/* Quick slice tabs inside Stage 1 when multi-block */}
        {traceA.blocks.length > 1 && (
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <span className="text-slate-400">Inspect padded slice:</span>
            {traceA.blocks.map((blk) => (
              <button
                key={blk.block_index}
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setSelectedBlock(blk.block_index);
                }}
                className={`rounded-lg border px-2.5 py-1 font-mono transition ${
                  selectedBlock === blk.block_index
                    ? 'border-sky-400 bg-sky-500/20 text-white'
                    : 'border-slate-800 bg-slate-950/70 text-slate-400 hover:text-slate-200'
                }`}
              >
                Block {blk.block_index + 1} (B{blk.block_index * 64}..B{blk.block_index * 64 + 63})
              </button>
            ))}
          </div>
        )}

        {/* 16 words x 4 bytes = 64-byte block map */}
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 lg:grid-cols-8">
          {Array.from({ length: 16 }, (_, wordIdx) => (
            <div
              key={wordIdx}
              className="rounded-xl border border-slate-800/90 bg-slate-950/80 p-2"
            >
              <div className="mb-1.5 flex items-center justify-between font-mono text-[10px] text-slate-500">
                <span>
                  W<sub>{wordIdx}</sub>
                </span>
                <span>
                  B{paddingStartOffset + wordIdx * 4}..{paddingStartOffset + wordIdx * 4 + 3}
                </span>
              </div>
              <div className="grid grid-cols-4 gap-1">
                {Array.from({ length: 4 }, (_, bOffset) => {
                  const localIdx = wordIdx * 4 + bOffset;
                  const globalIdx = paddingStartOffset + localIdx;
                  const byteVal = blockA.block_bytes[localIdx];
                  const isFlippedByte = flippedByteIndex === globalIdx;

                  let roleClass = 'border-slate-800 bg-slate-900/70 text-slate-500';
                  let roleLabel = 'Zero padding (0x00)';
                  if (globalIdx < msgLen) {
                    roleClass = 'border-sky-500/40 bg-sky-500/15 text-sky-200';
                    const ch = printableAscii(byteVal);
                    roleLabel = `Message byte #${globalIdx}${ch ? ` ('${ch}')` : ''}`;
                  } else if (globalIdx === msgLen) {
                    roleClass =
                      'border-emerald-400/60 bg-emerald-500/20 font-semibold text-emerald-200';
                    roleLabel = 'Appended 1-bit marker (0x80 = 10000000₂)';
                  } else if (globalIdx >= totalPadded - 8) {
                    roleClass = 'border-violet-400/50 bg-violet-500/20 text-violet-200';
                    roleLabel = `64-bit big-endian total length (${traceA.padding.message_bit_len} bits)`;
                  }

                  if (isFlippedByte) {
                    roleClass =
                      'border-rose-400 bg-rose-500/35 font-bold text-white shadow-[0_0_8px_rgba(244,63,94,0.65)]';
                  }

                  const ascii = globalIdx < msgLen ? printableAscii(byteVal) : null;

                  return (
                    <div
                      key={bOffset}
                      title={roleLabel}
                      className={`flex flex-col items-center rounded border py-1 font-mono text-[11px] ${roleClass}`}
                    >
                      <span>{formatByteHex(byteVal)}</span>
                      <span className="h-3 text-[9px] text-slate-400">
                        {ascii ?? (globalIdx === msgLen ? '10*' : '')}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          ))}
        </div>

        <ExplainPanel
          title="How padding & 64-byte block slicing work (and why 56 bytes is a boundary)"
          specRef="FIPS 180-4 §5.1.1"
          specUrl={FIPS_180_4_PDF_URL}
          rustCode={PAD_RUST_SNIPPET}
          rustSourcePath="crates/crypto-core/src/sha256.rs"
        >
          <p>
            SHA-256 processes data strictly in <strong>64-byte (512-bit) blocks</strong>. Before
            slicing into blocks, the entire message is padded <em>once at the very end</em>:
            first append a single <code className="font-mono text-emerald-300">1</code> bit (byte{' '}
            <code className="font-mono text-emerald-300">0x80</code>), then enough{' '}
            <code className="font-mono text-slate-300">0x00</code> bytes so the length reaches{' '}
            <code className="font-mono">56 mod 64</code>, and finally the 8-byte{' '}
            <Term id="big-endian">big-endian</Term> bit-length of the original unpadded message.
          </p>
          <p>
            Because padding happens only at the end, earlier blocks of a long message contain a full{' '}
            <strong>64 bytes of raw message data</strong> (zero padding). The 56-byte threshold
            applies only to the final block: if 56 to 64 bytes remain, adding{' '}
            <code className="font-mono">0x80</code> (1B) + length (8B) exceeds 64 bytes and spills
            into one extra final block. Always adding padding guarantees two distinct messages can
            never pad to the same byte string.
          </p>
        </ExplainPanel>
      </section>

      {/* OUTER MERKLE-DAMGARD BLOCK LOOP ENCLOSING PER-BLOCK STAGES 2, 3, 4 */}
      <MerkleDamgardChain
        blocksA={traceA.blocks}
        blocksB={traceB?.blocks ?? null}
        selectedBlock={selectedBlock}
        onSelectBlock={(idx) => {
          setIsPlaying(false);
          setSelectedBlock(idx);
        }}
        flippedByteIndex={flippedByteIndex}
        pulseHandoff={pulseHandoff}
      >
        {/* STAGE 2: MESSAGE SCHEDULE EXPANSION */}
        <section
          id="stage-2"
          className="scroll-mt-28 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-0.5">
              <div className="flex items-center gap-2">
                <span className="rounded bg-indigo-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-indigo-300">
                  Stage 2
                </span>
                <h3 className="text-base font-semibold text-white">
                  Message Schedule Expansion (16 → 64 Words W<sub>0</sub>..W<sub>63</sub>)
                </h3>
              </div>
              <p className="text-xs text-slate-400">
                Click any schedule word <code className="font-mono text-slate-200">W<sub>t</sub></code>{' '}
                below to trace its 4 recurrence inputs and <Term id="small-sigma0">σ₀</Term> /{' '}
                <Term id="small-sigma1">σ₁</Term> rotations. Word{' '}
                <code className="font-mono text-amber-300">
                  W<sub>{selectedRound}</sub>
                </code>{' '}
                is currently active in Stage 3 (Round {selectedRound}).
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
              <span className="rounded border border-teal-400/50 bg-teal-500/15 px-2 py-0.5 text-teal-200">
                W[t−16]
              </span>
              <span className="rounded border border-sky-400/50 bg-sky-500/15 px-2 py-0.5 text-sky-200">
                σ₀(W[t−15])
              </span>
              <span className="rounded border border-indigo-400/50 bg-indigo-500/15 px-2 py-0.5 text-indigo-200">
                W[t−7]
              </span>
              <span className="rounded border border-amber-400/50 bg-amber-500/15 px-2 py-0.5 text-amber-200">
                σ₁(W[t−2])
              </span>
            </div>
          </div>

          {/* 64-word interactive grid */}
          <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4 md:grid-cols-8">
            {blockA.schedule.map((item) => {
              const t = item.index;
              const altWord = blockB?.schedule[t]?.word;
              const diffBits = altWord !== undefined ? popcount32(xorU32(item.word, altWord)) : 0;

              const isSelected = t === selectedWord;
              const isActiveInRound = t === selectedRound;
              let highlightClass =
                t < 16
                  ? 'border-slate-800 bg-slate-950/90 text-sky-200 hover:border-slate-600'
                  : 'border-slate-800/80 bg-slate-950/60 text-slate-200 hover:border-slate-600';
              let roleTag: string | null = null;

              if (isSelected) {
                highlightClass =
                  'border-white bg-indigo-500/25 text-white ring-2 ring-white/70 shadow-md';
              } else if (scheduleAncestors) {
                if (t === scheduleAncestors.t16) {
                  highlightClass =
                    'border-teal-400/80 bg-teal-500/20 text-teal-100 ring-1 ring-teal-400/60';
                  roleTag = 't−16';
                } else if (t === scheduleAncestors.t15) {
                  highlightClass =
                    'border-sky-400/80 bg-sky-500/20 text-sky-100 ring-1 ring-sky-400/60';
                  roleTag = 't−15';
                } else if (t === scheduleAncestors.t7) {
                  highlightClass =
                    'border-indigo-400/80 bg-indigo-500/20 text-indigo-100 ring-1 ring-indigo-400/60';
                  roleTag = 't−7';
                } else if (t === scheduleAncestors.t2) {
                  highlightClass =
                    'border-amber-400/80 bg-amber-500/20 text-amber-100 ring-1 ring-amber-400/60';
                  roleTag = 't−2';
                }
              }

              return (
                <button
                  key={t}
                  type="button"
                  onClick={() => setSelectedWord(t)}
                  className={`flex flex-col rounded-lg border px-2 py-1.5 text-left font-mono transition ${highlightClass}`}
                >
                  <div className="flex w-full items-center justify-between gap-1 text-[10px]">
                    <span className="text-slate-400">
                      W<sub>{t}</sub>
                    </span>
                    {roleTag ? (
                      <span className="font-semibold">{roleTag}</span>
                    ) : diffBits > 0 ? (
                      <span className="rounded bg-rose-500/30 px-1 text-[9px] font-bold text-rose-200">
                        Δ{diffBits}
                      </span>
                    ) : isActiveInRound ? (
                      <span className="rounded bg-amber-500/25 px-1 text-[9px] font-semibold text-amber-200">
                        R{t}
                      </span>
                    ) : (
                      t < 16 && <span className="text-[9px] text-sky-400/70">msg</span>
                    )}
                  </div>
                  <div className="mt-0.5 text-xs tracking-tight">{formatHex32(item.word)}</div>
                </button>
              );
            })}
          </div>

          {/* Selected Schedule Word Breakdown */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/85 p-4">
            {selectedWord < 16 ? (
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1 text-xs">
                  <div className="font-mono font-semibold text-sky-300">
                    Direct Message Word W<sub>{selectedWord}</sub> (Block bytes {selectedWord * 4}..
                    {selectedWord * 4 + 3})
                  </div>
                  <p className="text-slate-400">
                    The first 16 words (<code className="font-mono">W<sub>0</sub>..W<sub>15</sub></code>)
                    come directly from slicing the 64-byte block into 4-byte{' '}
                    <Term id="big-endian">big-endian</Term> words. Click any{' '}
                    <button
                      type="button"
                      onClick={() => setSelectedWord(16)}
                      className="font-mono text-indigo-300 underline hover:text-indigo-200"
                    >
                      W<sub>16</sub>..W<sub>63</sub>
                    </button>{' '}
                    to inspect recursive expansion.
                  </p>
                </div>
                <div className="min-w-[250px]">
                  <Word32View
                    label={
                      <>
                        W<sub>{selectedWord}</sub>
                      </>
                    }
                    value={wordTraceA.word}
                    altValue={wordTraceB?.word}
                    accent="sky"
                  />
                </div>
              </div>
            ) : (
              <div className="space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="font-mono text-slate-200">
                    W<sub>{selectedWord}</sub> ={' '}
                    <span className="text-teal-300">
                      W<sub>{selectedWord - 16}</sub>
                    </span>{' '}
                    <Term id="add32">⊞</Term>{' '}
                    <span className="text-sky-300">
                      <Term id="small-sigma0">σ₀</Term>(W<sub>{selectedWord - 15}</sub>)
                    </span>{' '}
                    <Term id="add32">⊞</Term>{' '}
                    <span className="text-indigo-300">
                      W<sub>{selectedWord - 7}</sub>
                    </span>{' '}
                    <Term id="add32">⊞</Term>{' '}
                    <span className="text-amber-300">
                      <Term id="small-sigma1">σ₁</Term>(W<sub>{selectedWord - 2}</sub>)
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500">
                    Click any card to expand 32-bit binary digits
                  </span>
                </div>

                <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
                  <Word32View
                    label={
                      <>
                        W<sub>{selectedWord - 16}</sub>
                      </>
                    }
                    sublabel="t−16"
                    value={wordTraceA.w_t_16!}
                    altValue={wordTraceB?.w_t_16 ?? undefined}
                    accent="emerald"
                  />
                  <Word32View
                    label={
                      <>
                        σ₀(W<sub>{selectedWord - 15}</sub>)
                      </>
                    }
                    sublabel="t−15"
                    value={wordTraceA.sigma0!}
                    altValue={wordTraceB?.sigma0 ?? undefined}
                    accent="sky"
                  />
                  <Word32View
                    label={
                      <>
                        W<sub>{selectedWord - 7}</sub>
                      </>
                    }
                    sublabel="t−7"
                    value={wordTraceA.w_t_7!}
                    altValue={wordTraceB?.w_t_7 ?? undefined}
                    accent="indigo"
                  />
                  <Word32View
                    label={
                      <>
                        σ₁(W<sub>{selectedWord - 2}</sub>)
                      </>
                    }
                    sublabel="t−2"
                    value={wordTraceA.sigma1!}
                    altValue={wordTraceB?.sigma1 ?? undefined}
                    accent="amber"
                  />
                  <Word32View
                    label={
                      <>
                        W<sub>{selectedWord}</sub>
                      </>
                    }
                    sublabel={
                      <>
                        sum mod 2<sup>32</sup>
                      </>
                    }
                    value={wordTraceA.word}
                    altValue={wordTraceB?.word}
                    accent="violet"
                  />
                </div>

                {/* Internal bit rotations inside small sigma0 & small sigma1 */}
                <div className="grid gap-3 pt-1 md:grid-cols-2">
                  <div className="rounded-lg border border-slate-800/90 bg-slate-900/50 p-3 font-mono text-[11px]">
                    <div className="mb-1.5 text-sky-300">
                      σ₀(W<sub>{selectedWord - 15}</sub> = {formatHex32(wordTraceA.w_t_15!)})
                    </div>
                    <div className="space-y-0.5 text-slate-400">
                      <div>
                        <Term id="rotr">ROTR⁷</Term> : {formatHex32(rotr32(wordTraceA.w_t_15!, 7))}
                      </div>
                      <div>
                        <Term id="rotr">ROTR¹⁸</Term>: {formatHex32(rotr32(wordTraceA.w_t_15!, 18))}
                      </div>
                      <div>
                        <Term id="shr">SHR³</Term>  : {formatHex32(shr32(wordTraceA.w_t_15!, 3))}
                      </div>
                      <div className="border-t border-slate-800 pt-1 text-sky-200">
                        <Term id="xor">⊕</Term> XOR = {formatHex32(wordTraceA.sigma0!)}
                      </div>
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-800/90 bg-slate-900/50 p-3 font-mono text-[11px]">
                    <div className="mb-1.5 text-amber-300">
                      σ₁(W<sub>{selectedWord - 2}</sub> = {formatHex32(wordTraceA.w_t_2!)})
                    </div>
                    <div className="space-y-0.5 text-slate-400">
                      <div>
                        <Term id="rotr">ROTR¹⁷</Term>: {formatHex32(rotr32(wordTraceA.w_t_2!, 17))}
                      </div>
                      <div>
                        <Term id="rotr">ROTR¹⁹</Term>: {formatHex32(rotr32(wordTraceA.w_t_2!, 19))}
                      </div>
                      <div>
                        <Term id="shr">SHR¹⁰</Term> : {formatHex32(shr32(wordTraceA.w_t_2!, 10))}
                      </div>
                      <div className="border-t border-slate-800 pt-1 text-amber-200">
                        <Term id="xor">⊕</Term> XOR = {formatHex32(wordTraceA.sigma1!)}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>

          <ExplainPanel
            title="How the 64-word Message Schedule turns 16 block words into 64 round inputs"
            specRef="FIPS 180-4 §6.2.2 (Step 1)"
            specUrl={FIPS_180_4_PDF_URL}
            rustCode={SCHEDULE_RUST_SNIPPET}
            rustSourcePath="crates/crypto-core/src/sha256.rs"
          >
            <p>
              Stage 3 runs 64 compression rounds and consumes one 32-bit word{' '}
              <code className="font-mono">W<sub>t</sub></code> per round. Rather than reusing the 16
              raw block words four times (which would invite local differential cancellations),
              SHA-256 derives <code className="font-mono">W<sub>16</sub>..W<sub>63</sub></code>{' '}
              recursively from four earlier words using <Term id="small-sigma0">σ₀</Term>,{' '}
              <Term id="small-sigma1">σ₁</Term>, and{' '}
              <Term id="add32">
                addition mod 2<sup>32</sup>
              </Term>
              .
            </p>
            <p>
              Try enabling <strong>Avalanche Diff</strong> above and inspecting{' '}
              <code className="font-mono">W<sub>0</sub>..W<sub>63</sub></code>: flipping 1 bit in{' '}
              <code className="font-mono">W<sub>0</sub></code> stays isolated through{' '}
              <code className="font-mono">W<sub>15</sub></code>, enters{' '}
              <code className="font-mono">W<sub>16</sub></code>, and rapidly infects nearly every
              subsequent word through <code className="font-mono">W<sub>63</sub></code>.
            </p>
          </ExplainPanel>
        </section>

        {/* STAGE 3: 64-ROUND COMPRESSION FUNCTION */}
        <section
          id="stage-3"
          className="scroll-mt-28 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-0.5">
              <div className="flex items-center gap-2">
                <span className="rounded bg-amber-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-amber-300">
                  Stage 3
                </span>
                <h3 className="text-base font-semibold text-white">
                  64-Round Compression Function (Round {selectedRound} of 63)
                </h3>
              </div>
              <p className="text-xs text-slate-400">
                Step or animate through rounds <code className="font-mono">0..63</code>. Click{' '}
                <code className="font-mono text-amber-200">Σ₁</code>,{' '}
                <code className="font-mono text-amber-200">Ch</code>,{' '}
                <code className="font-mono text-sky-200">Σ₀</code>, or{' '}
                <code className="font-mono text-sky-200">Maj</code> to open its bit-level breakdown.
              </p>
            </div>

            {/* Playback controls */}
            <div className="flex flex-wrap items-center gap-1.5 text-xs">
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setSelectedRound(0);
                }}
                className="rounded-lg border border-slate-700 bg-slate-800 px-2 py-1 font-mono text-slate-200 hover:border-slate-500"
                title="First round (0)"
              >
                ⏮ 0
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setSelectedRound((r) => Math.max(0, r - 1));
                }}
                className="rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 font-mono text-slate-200 hover:border-slate-500"
              >
                ◀
              </button>
              <button
                type="button"
                onClick={() => {
                  if (!isPlaying && selectedRound >= 63) {
                    setSelectedRound(0);
                  }
                  setIsPlaying((p) => !p);
                }}
                className="rounded-lg border border-indigo-400/60 bg-indigo-500/25 px-3 py-1 font-medium text-indigo-100 hover:bg-indigo-500/35"
              >
                {isPlaying ? '⏸ Pause' : '▶ Animate'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setSelectedRound((r) => Math.min(63, r + 1));
                }}
                className="rounded-lg border border-slate-700 bg-slate-800 px-2.5 py-1 font-mono text-slate-200 hover:border-slate-500"
              >
                ▶
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsPlaying(false);
                  setSelectedRound(63);
                }}
                className="rounded-lg border border-slate-700 bg-slate-800 px-2 py-1 font-mono text-slate-200 hover:border-slate-500"
                title="Final round (63)"
              >
                63 ⏭
              </button>

              <select
                aria-label="Animation speed"
                value={playSpeedMs}
                onChange={(e) => setPlaySpeedMs(Number(e.target.value))}
                className="ml-1 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-xs text-slate-300"
              >
                <option value={700}>Slow</option>
                <option value={450}>1× Speed</option>
                <option value={200}>2× Speed</option>
                <option value={90}>4× Fast</option>
              </select>
            </div>
          </div>

          {/* Multi-block incoming state banner */}
          {selectedBlock > 0 && selectedRound === 0 && (
            <div
              className={`flex flex-wrap items-center justify-between gap-2 rounded-xl border px-4 py-2 text-xs transition ${
                pulseHandoff
                  ? 'border-emerald-400 bg-emerald-500/20 text-emerald-100'
                  : 'border-indigo-500/35 bg-indigo-950/25 text-indigo-200'
              }`}
            >
              <span>
                Round 0 starts with{' '}
                <code className="font-mono">
                  [a..h] = H<sup>{selectedBlock}</sup>
                </code>{' '}
                carried over from Block {selectedBlock} Stage 4.
              </span>
              <button
                type="button"
                onClick={() => {
                  setSelectedBlock(selectedBlock - 1);
                  document
                    .getElementById('stage-4')
                    ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                }}
                className="rounded border border-indigo-400/50 bg-indigo-500/20 px-2.5 py-0.5 font-mono text-[11px] hover:bg-indigo-500/35"
              >
                ← Inspect Block {selectedBlock} Stage 4
              </button>
            </div>
          )}

          {/* Round Scrubber + Avalanche Sparkline */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-3">
            {roundAvalancheCounts && (
              <div className="mb-2 space-y-1">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-rose-200">
                    State Avalanche Curve (differing bits across registers a..h after each round)
                  </span>
                  <span className="font-mono text-rose-300">
                    Round {selectedRound}: {roundAvalancheCounts[selectedRound]} / 256 bits differ
                  </span>
                </div>
                <div className="flex h-12 items-end gap-px pt-1">
                  {roundAvalancheCounts.map((count, rIdx) => {
                    const heightPct = Math.max(6, Math.round((count / 256) * 100));
                    const isCurrent = rIdx === selectedRound;
                    return (
                      <button
                        key={rIdx}
                        type="button"
                        title={`Round ${rIdx}: ${count}/256 state bits differ`}
                        onClick={() => {
                          setIsPlaying(false);
                          setSelectedRound(rIdx);
                        }}
                        className="flex h-full flex-1 items-end"
                      >
                        <span
                          style={{ height: `${heightPct}%` }}
                          className={`w-full rounded-t-[1px] transition-all ${
                            isCurrent
                              ? 'bg-white shadow-[0_0_6px_rgba(255,255,255,0.9)]'
                              : count > 0
                                ? 'bg-rose-500/80 hover:bg-rose-400'
                                : 'bg-slate-800 hover:bg-slate-600'
                          }`}
                        />
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="flex items-center gap-3">
              <span className="font-mono text-xs text-slate-400">Round {selectedRound}</span>
              <input
                type="range"
                min={0}
                max={63}
                value={selectedRound}
                onChange={(e) => {
                  setIsPlaying(false);
                  setSelectedRound(Number(e.target.value));
                }}
                className="flex-1 accent-indigo-400"
              />
              <span className="font-mono text-xs text-slate-500">0..63</span>
            </div>
          </div>

          {/* Dataflow Focus Filter Pills */}
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-400">Highlight path:</span>
            {(
              [
                ['all', 'All Paths'],
                ['t1', 'T₁ Mixer (e, f, g, h + Kₜ + Wₜ → new e & new a)'],
                ['t2', 'T₂ Mixer (a, b, c → new a)'],
                ['shift', 'Register Shifts (a→b, b→c, c→d, e→f, f→g, g→h)'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setMixerFocus(id)}
                className={`rounded-lg border px-2.5 py-1 transition ${
                  mixerFocus === id
                    ? 'border-indigo-400 bg-indigo-500/20 text-white'
                    : 'border-slate-800 bg-slate-900/70 text-slate-400 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {/* 3-Column Compression Round Diagram */}
          <div className="grid gap-4 lg:grid-cols-12">
            {/* Column 1: Input Registers a..h */}
            <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-950/75 p-3.5 lg:col-span-3">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-200">Round {selectedRound} Input</span>
                <span className="font-mono text-[11px] text-slate-500">
                  {selectedRound === 0 ? (
                    selectedBlock === 0 ? (
                      <>
                        H<sup>0</sup> (√2..√19)
                      </>
                    ) : (
                      <>
                        H<sup>{selectedBlock}</sup>
                      </>
                    )
                  ) : (
                    `from R${selectedRound - 1}`
                  )}
                </span>
              </div>

              <div className="space-y-1.5">
                {REGISTER_NAMES.map((regName, idx) => {
                  const inT1 = T1_INPUT_REGS.has(idx);
                  const inT2 = T2_INPUT_REGS.has(idx);
                  let accent: 'slate' | 'amber' | 'sky' = 'slate';
                  let dim = false;

                  if (mixerFocus === 't1') {
                    accent = inT1 ? 'amber' : 'slate';
                    dim = !inT1;
                  } else if (mixerFocus === 't2') {
                    accent = inT2 ? 'sky' : 'slate';
                    dim = !inT2;
                  } else if (mixerFocus === 'shift') {
                    dim = idx === 3 || idx === 7;
                  } else {
                    accent = inT2 ? 'sky' : inT1 ? 'amber' : 'slate';
                  }

                  return (
                    <div key={regName} className={dim ? 'opacity-35 transition' : 'transition'}>
                      <Word32View
                        label={regName}
                        sublabel={
                          selectedRound === 0 && selectedBlock === 0
                            ? `√${FIRST_64_PRIMES[idx]}`
                            : undefined
                        }
                        value={roundA.input_state[idx]}
                        altValue={roundB?.input_state[idx]}
                        accent={accent}
                        compact
                      />
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Column 2: T1 & T2 Non-Linear Mixers */}
            <div className="flex flex-col justify-between gap-3 lg:col-span-6">
              {/* T1 Mixer Card */}
              <div
                onMouseEnter={() => setMixerFocus('t1')}
                onMouseLeave={() => setMixerFocus('all')}
                className={`space-y-2.5 rounded-xl border p-4 transition ${
                  mixerFocus === 't2' || mixerFocus === 'shift'
                    ? 'border-slate-800 bg-slate-950/50 opacity-40'
                    : 'border-amber-500/45 bg-amber-950/15'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-amber-300">
                    T<sub>1</sub> Message &amp; Key Injection Mixer
                  </span>
                  <span className="font-mono text-[11px] text-slate-300">
                    T<sub>1</sub> = h <Term id="add32">⊞</Term> <Term id="big-sigma1">Σ₁(e)</Term>{' '}
                    <Term id="add32">⊞</Term> <Term id="ch">Ch(e,f,g)</Term>{' '}
                    <Term id="add32">⊞</Term>{' '}
                    <Term id="round-constants-k">
                      K<sub>{selectedRound}</sub>
                    </Term>{' '}
                    <Term id="add32">⊞</Term> W<sub>{selectedRound}</sub>
                  </span>
                </div>

                <div className="grid gap-2 sm:grid-cols-2">
                  <Word32View
                    label="h"
                    value={roundA.input_state[7]}
                    altValue={roundB?.input_state[7]}
                    accent="amber"
                    compact
                  />
                  <div className="space-y-1">
                    <Word32View
                      label="Σ₁(e)"
                      value={roundA.sigma1_e}
                      altValue={roundB?.sigma1_e}
                      accent="amber"
                      compact
                    />
                    <button
                      type="button"
                      onClick={() => toggleSubOp('sigma1')}
                      className={`w-full rounded border px-2 py-0.5 font-mono text-[10px] transition ${
                        inspectedSubOp === 'sigma1'
                          ? 'border-indigo-400 bg-indigo-500/25 text-white'
                          : 'border-slate-800 bg-slate-900/80 text-amber-300/90 hover:border-amber-400/50'
                      }`}
                    >
                      {inspectedSubOp === 'sigma1' ? 'Hide Σ₁ bit breakdown' : 'Inspect Σ₁(e) bits ▾'}
                    </button>
                  </div>
                  <div className="space-y-1">
                    <Word32View
                      label="Ch(e,f,g)"
                      value={roundA.ch_efg}
                      altValue={roundB?.ch_efg}
                      accent="amber"
                      compact
                    />
                    <button
                      type="button"
                      onClick={() => toggleSubOp('ch')}
                      className={`w-full rounded border px-2 py-0.5 font-mono text-[10px] transition ${
                        inspectedSubOp === 'ch'
                          ? 'border-indigo-400 bg-indigo-500/25 text-white'
                          : 'border-slate-800 bg-slate-900/80 text-amber-300/90 hover:border-amber-400/50'
                      }`}
                    >
                      {inspectedSubOp === 'ch' ? 'Hide Ch bit breakdown' : 'Inspect Ch(e,f,g) bits ▾'}
                    </button>
                  </div>
                  <Word32View
                    label={
                      <>
                        K<sub>{selectedRound}</sub>
                      </>
                    }
                    sublabel={`∛${FIRST_64_PRIMES[selectedRound]}`}
                    value={roundA.k}
                    accent="slate"
                    compact
                  />
                  <div className="space-y-1">
                    <Word32View
                      label={
                        <>
                          W<sub>{selectedRound}</sub>
                        </>
                      }
                      sublabel="schedule"
                      value={roundA.w}
                      altValue={roundB?.w}
                      accent="indigo"
                      compact
                    />
                    <button
                      type="button"
                      onClick={() => jumpToScheduleWord(selectedRound)}
                      className="w-full rounded border border-slate-800 bg-slate-900/80 px-2 py-0.5 font-mono text-[10px] text-indigo-300 transition hover:border-indigo-400/50 hover:text-white"
                    >
                      Trace W<sub>{selectedRound}</sub> in Stage 2 ↑
                    </button>
                  </div>
                  <Word32View
                    label={
                      <>
                        T<sub>1</sub>
                      </>
                    }
                    sublabel={
                      <>
                        sum mod 2<sup>32</sup>
                      </>
                    }
                    value={roundA.t1}
                    altValue={roundB?.t1}
                    accent="amber"
                    compact
                  />
                </div>
              </div>

              {/* T2 Mixer Card */}
              <div
                onMouseEnter={() => setMixerFocus('t2')}
                onMouseLeave={() => setMixerFocus('all')}
                className={`space-y-2.5 rounded-xl border p-4 transition ${
                  mixerFocus === 't1' || mixerFocus === 'shift'
                    ? 'border-slate-800 bg-slate-950/50 opacity-40'
                    : 'border-sky-500/45 bg-sky-950/15'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-sky-300">
                    T<sub>2</sub> Majority Diffusion Mixer
                  </span>
                  <span className="font-mono text-[11px] text-slate-300">
                    T<sub>2</sub> = <Term id="big-sigma0">Σ₀(a)</Term> <Term id="add32">⊞</Term>{' '}
                    <Term id="maj">Maj(a,b,c)</Term>
                  </span>
                </div>

                <div className="grid gap-2 sm:grid-cols-3">
                  <div className="space-y-1">
                    <Word32View
                      label="Σ₀(a)"
                      value={roundA.sigma0_a}
                      altValue={roundB?.sigma0_a}
                      accent="sky"
                      compact
                    />
                    <button
                      type="button"
                      onClick={() => toggleSubOp('sigma0')}
                      className={`w-full rounded border px-2 py-0.5 font-mono text-[10px] transition ${
                        inspectedSubOp === 'sigma0'
                          ? 'border-indigo-400 bg-indigo-500/25 text-white'
                          : 'border-slate-800 bg-slate-900/80 text-sky-300/90 hover:border-sky-400/50'
                      }`}
                    >
                      {inspectedSubOp === 'sigma0' ? 'Hide Σ₀ bits' : 'Inspect Σ₀ bits ▾'}
                    </button>
                  </div>
                  <div className="space-y-1">
                    <Word32View
                      label="Maj(a,b,c)"
                      value={roundA.maj_abc}
                      altValue={roundB?.maj_abc}
                      accent="sky"
                      compact
                    />
                    <button
                      type="button"
                      onClick={() => toggleSubOp('maj')}
                      className={`w-full rounded border px-2 py-0.5 font-mono text-[10px] transition ${
                        inspectedSubOp === 'maj'
                          ? 'border-indigo-400 bg-indigo-500/25 text-white'
                          : 'border-slate-800 bg-slate-900/80 text-sky-300/90 hover:border-sky-400/50'
                      }`}
                    >
                      {inspectedSubOp === 'maj' ? 'Hide Maj bits' : 'Inspect Maj bits ▾'}
                    </button>
                  </div>
                  <Word32View
                    label={
                      <>
                        T<sub>2</sub>
                      </>
                    }
                    sublabel={
                      <>
                        sum mod 2<sup>32</sup>
                      </>
                    }
                    value={roundA.t2}
                    altValue={roundB?.t2}
                    accent="sky"
                    compact
                  />
                </div>
              </div>

              {/* State Update Wiring Legend */}
              <div className="rounded-xl border border-slate-800 bg-slate-950/80 px-4 py-2.5 font-mono text-[11px] text-slate-300">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>
                    <strong className="text-emerald-300">a'</strong> = T<sub>1</sub> ⊞ T<sub>2</sub>
                  </span>
                  <span>
                    <strong className="text-amber-300">e'</strong> = d ⊞ T<sub>1</sub>
                  </span>
                  <span className="text-slate-400">b'=a · c'=b · d'=c · f'=e · g'=f · h'=g</span>
                </div>
              </div>
            </div>

            {/* Column 3: Output Registers a'..h' */}
            <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-950/75 p-3.5 lg:col-span-3">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-200">Round {selectedRound} Output</span>
                <span className="font-mono text-[11px] text-slate-500">a'..h'</span>
              </div>

              <div className="space-y-1.5">
                {REGISTER_NAMES.map((regName, idx) => {
                  const isNewA = idx === 0;
                  const isNewE = idx === 4;
                  let accent: 'slate' | 'emerald' | 'amber' = 'slate';
                  let sublabel: ReactNode = `← ${REGISTER_NAMES[idx - 1] ?? ''}`;
                  let dim = false;

                  if (isNewA) {
                    accent = 'emerald';
                    sublabel = (
                      <>
                        T<sub>1</sub>⊞T<sub>2</sub>
                      </>
                    );
                  } else if (isNewE) {
                    accent = 'amber';
                    sublabel = (
                      <>
                        d⊞T<sub>1</sub>
                      </>
                    );
                  }

                  if (mixerFocus === 't1') {
                    dim = !isNewA && !isNewE;
                  } else if (mixerFocus === 't2') {
                    dim = !isNewA;
                  } else if (mixerFocus === 'shift') {
                    dim = isNewA || isNewE;
                  }

                  return (
                    <div key={regName} className={dim ? 'opacity-35 transition' : 'transition'}>
                      <Word32View
                        label={`${regName}'`}
                        sublabel={sublabel}
                        value={roundA.output_state[idx]}
                        altValue={roundB?.output_state[idx]}
                        accent={accent}
                        compact
                      />
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Bit-level Sub-Operation Glass-Box Inspector */}
          {inspectedSubOp && (
            <SubOpInspector
              op={inspectedSubOp}
              round={roundA}
              onClose={() => setInspectedSubOp(null)}
            />
          )}

          <ExplainPanel
            title="Where initial a..h & K[0..63] come from, and how 64 rounds scramble state"
            specRef="FIPS 180-4 §5.3.3 & §6.2.2"
            specUrl={FIPS_180_4_PDF_URL}
            rustCode={COMPRESS_RUST_SNIPPET}
            rustSourcePath="crates/crypto-core/src/sha256.rs"
          >
            <p>
              <strong>
                Where do initial registers <code className="font-mono">a..h</code> come from?
              </strong>{' '}
              For <strong>Block 1</strong>, <code className="font-mono">[a..h]</code> are loaded
              from the fixed 256-bit Initial Hash Value{' '}
              <Term id="iv-h0">
                H<sup>0</sup>
              </Term>{' '}
              (<code className="font-mono">IV[0..7]</code>), defined as the first 32 bits of the
              fractional parts of the square roots of the first 8 primes (
              <code className="font-mono">√2, √3, √5, √7, √11, √13, √17, √19</code>). For every
              subsequent <strong>Block i &gt; 1</strong>, <code className="font-mono">[a..h]</code>{' '}
              start from the previous block’s Stage 4 output state{' '}
              <code className="font-mono">
                H<sup>i−1</sup>
              </code>
              .
            </p>
            <p>
              <strong>
                Where do round constants <code className="font-mono">K<sub>0</sub>..K<sub>63</sub></code>{' '}
                come from?
              </strong>{' '}
              They are the first 32 bits of the fractional parts of the cube roots of the first 64
              primes (<code className="font-mono">∛2 .. ∛311</code>). Using simple irrational roots
              ("nothing-up-my-sleeve" numbers) gives designers no hidden degrees of freedom to plant
              a backdoor while making every round asymmetric.
            </p>
            <p>
              <strong>Why 64 rounds?</strong> In each round, 6 registers simply shift down one slot
              while{' '}
              <code className="font-mono text-amber-300">
                e' = d ⊞ T<sub>1</sub>
              </code>{' '}
              and{' '}
              <code className="font-mono text-emerald-300">
                a' = T<sub>1</sub> ⊞ T<sub>2</sub>
              </code>{' '}
              inject non-linear combinations of <Term id="xor">XOR</Term> rotations (
              <Term id="big-sigma0">Σ₀</Term>, <Term id="big-sigma1">Σ₁</Term>), bitwise
              multiplexers (<Term id="ch">Ch</Term>, <Term id="maj">Maj</Term>), and{' '}
              <Term id="add32">
                modular addition mod 2<sup>32</sup>
              </Term>
              . Mixing these incompatible algebraic operations prevents solving the rounds as a
              linear system.
            </p>
          </ExplainPanel>
        </section>

        {/* STAGE 4: DAVIES-MEYER FEED-FORWARD */}
        <section
          id="stage-4"
          className="scroll-mt-28 space-y-4 rounded-2xl border border-slate-800 bg-slate-900/70 p-5"
        >
          <div className="space-y-0.5">
            <div className="flex items-center gap-2">
              <span className="rounded bg-emerald-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-300">
                Stage 4
              </span>
              <h3 className="text-base font-semibold text-white">
                Davies–Meyer Feed-Forward — Output State H<sup>{selectedBlock + 1}</sup>
              </h3>
            </div>
            <p className="text-xs text-slate-400">
              Adds Block {selectedBlock + 1}’s starting state{' '}
              <code className="font-mono text-slate-200">
                {selectedBlock === 0 ? (
                  <>
                    H<sup>0</sup> (IV = √2..√19)
                  </>
                ) : (
                  <>
                    H<sup>{selectedBlock}</sup> (from Block {selectedBlock})
                  </>
                )}
              </code>{' '}
              modulo 2<sup>32</sup> to the Round 63 output{' '}
              <code className="font-mono">
                [a<sub>63</sub>..h<sub>63</sub>]
              </code>
              .
            </p>
          </div>

          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            {Array.from({ length: 8 }, (_, i) => (
              <div
                key={i}
                className="space-y-1.5 rounded-xl border border-slate-800 bg-slate-950/80 p-3"
              >
                <div className="flex items-center justify-between font-mono text-xs text-slate-400">
                  <span>
                    H<sup>{selectedBlock + 1}</sup>[{i}]
                  </span>
                  <span>
                    H<sup>{selectedBlock}</sup>[{i}] ⊞ {REGISTER_NAMES[i]}
                    <sub>63</sub>
                  </span>
                </div>
                <Word32View
                  label={
                    selectedBlock === 0 ? (
                      `IV[${i}]`
                    ) : (
                      <>
                        H<sup>{selectedBlock}</sup>[{i}]
                      </>
                    )
                  }
                  sublabel={selectedBlock === 0 ? `√${FIRST_64_PRIMES[i]}` : `from B${selectedBlock}`}
                  value={blockA.initial_state[i]}
                  altValue={blockB?.initial_state[i]}
                  accent="slate"
                  compact
                  showBits={false}
                />
                <Word32View
                  label={
                    <>
                      {REGISTER_NAMES[i]}
                      <sub>63</sub>
                    </>
                  }
                  value={blockA.compressed_state[i]}
                  altValue={blockB?.compressed_state[i]}
                  accent="indigo"
                  compact
                  showBits={false}
                />
                <Word32View
                  label={
                    <>
                      H<sup>{selectedBlock + 1}</sup>[{i}]
                    </>
                  }
                  value={blockA.output_state[i]}
                  altValue={blockB?.output_state[i]}
                  accent="emerald"
                  compact
                />
              </div>
            ))}
          </div>

          {/* Multi-Block Handoff Bridge OR Final Digest Concatenation */}
          {!isFinalBlock ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-500/40 bg-emerald-950/25 px-4 py-3 text-xs">
              <div className="space-y-0.5">
                <div className="font-semibold text-emerald-200">
                  State Handoff: H<sup>{selectedBlock + 1}</sup> flows directly into Block{' '}
                  {selectedBlock + 2}
                </div>
                <p className="text-slate-300">
                  These 8 output words become <code className="font-mono">IV[0..7]</code> (and Round
                  0 starting registers <code className="font-mono">a..h</code>) for Block{' '}
                  {selectedBlock + 2}.
                </p>
              </div>
              <button
                type="button"
                onClick={() => followHandoffToBlock(selectedBlock + 1)}
                className="rounded-lg border border-emerald-400/60 bg-emerald-500/20 px-3.5 py-2 font-mono font-semibold text-emerald-100 transition hover:bg-emerald-500/35"
              >
                Follow H<sup>{selectedBlock + 1}</sup> into Block {selectedBlock + 2} →
              </button>
            </div>
          ) : (
            <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/20 px-4 py-3 text-xs">
              <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold text-emerald-200">
                  Final Step: Concatenate H<sup>{selectedBlock + 1}</sup>[0..7] → 256-Bit SHA-256
                  Digest
                </span>
                <span className="font-mono text-[11px] text-slate-400">
                  8 × 32 bits = 256 bits (64 hex chars)
                </span>
              </div>
              <div className="font-mono text-xs break-all text-emerald-300">
                {traceA.digest_words.map((w, i) => (
                  <span key={i}>
                    {i > 0 && <span className="mx-1 text-slate-600">‖</span>}
                    {formatHex32(w)}
                  </span>
                ))}
              </div>
            </div>
          )}

          <ExplainPanel
            title="Why Davies–Meyer feed-forward is essential (the Meet-in-the-Middle attack)"
            specRef="FIPS 180-4 §6.2.2 (Step 4)"
            specUrl={FIPS_180_4_PDF_URL}
            rustCode={FEED_FORWARD_RUST_SNIPPET}
            rustSourcePath="crates/crypto-core/src/sha256.rs"
          >
            <p>
              <strong>
                What is <code className="font-mono">IV[0..7]</code> here?
              </strong>{' '}
              For Block 1 it is the fixed constant{' '}
              <Term id="iv-h0">
                H<sup>0</sup>
              </Term>{' '}
              (<code className="font-mono">√2..√19</code>); for Block{' '}
              <code className="font-mono">i &gt; 1</code> it is the output state{' '}
              <code className="font-mono">
                H<sup>i−1</sup>
              </code>{' '}
              produced by Block <code className="font-mono">i − 1</code>.
            </p>
            <p>
              <strong>
                Why not just output Round 63’s{' '}
                <code className="font-mono">
                  [a<sub>63</sub>..h<sub>63</sub>]
                </code>
                ?
              </strong>{' '}
              Every single SHA-256 round is <em>invertible</em> once you know the message block{' '}
              <code className="font-mono">M</code> (and therefore{' '}
              <code className="font-mono">
                W<sub>0</sub>..W<sub>63</sub>
              </code>
              ): from <code className="font-mono">[a'..h']</code> you know{' '}
              <code className="font-mono">a..c</code> and <code className="font-mono">e..g</code>,
              recompute{' '}
              <code className="font-mono">
                T<sub>2</sub>
              </code>
              , recover{' '}
              <code className="font-mono">
                T<sub>1</sub> = a' − T<sub>2</sub>
              </code>
              , then recover{' '}
              <code className="font-mono">
                d = e' − T<sub>1</sub>
              </code>{' '}
              and <code className="font-mono">h</code>.
            </p>
            <p>
              <strong>Why is that catastrophic in a preimage attack?</strong> Suppose an attacker is
              given a target hash <code className="font-mono">Y</code> and wants to find{' '}
              <em>any</em> 2-block message{' '}
              <code className="font-mono">
                (M<sub>1</sub>, M<sub>2</sub>)
              </code>{' '}
              hashing to <code className="font-mono">Y</code>. The attacker{' '}
              <strong>
                chooses M<sub>2</sub> freely
              </strong>{' '}
              (so they <em>know</em>{' '}
              <code className="font-mono">
                W<sub>0</sub>..W<sub>63</sub>
              </code>{' '}
              for{' '}
              <code className="font-mono">
                M<sub>2</sub>
              </code>
              !). Without Stage 4, they could run forward from{' '}
              <code className="font-mono">
                H<sup>0</sup>
              </code>{' '}
              for 2<sup>128</sup> random{' '}
              <code className="font-mono">
                M<sub>1</sub>
              </code>{' '}
              blocks and simultaneously run <strong>backward</strong> from{' '}
              <code className="font-mono">Y</code> for 2<sup>128</sup> random{' '}
              <code className="font-mono">
                M<sub>2</sub>
              </code>{' '}
              blocks, finding a Meet-in-the-Middle match in only{' '}
              <strong>
                2<sup>128</sup> work
              </strong>{' '}
              instead of 2<sup>256</sup>!
            </p>
            <p>
              Adding{' '}
              <code className="font-mono text-emerald-300">
                H<sup>i</sup> = H<sup>i−1</sup> ⊞ [a<sub>63</sub>..h<sub>63</sub>]
              </code>{' '}
              (the <Term id="davies-meyer">Davies–Meyer</Term> construction) breaks backward
              inversion: even when the attacker chooses{' '}
              <code className="font-mono">
                M<sub>2</sub>
              </code>
              , they cannot subtract{' '}
              <code className="font-mono">
                H<sup>i−1</sup>
              </code>{' '}
              from <code className="font-mono">Y</code> to begin reversing Round 63 because{' '}
              <code className="font-mono">
                H<sup>i−1</sup>
              </code>{' '}
              is the exact unknown intermediate state they are trying to find.
            </p>
          </ExplainPanel>
        </section>
      </MerkleDamgardChain>
    </div>
  );
}
