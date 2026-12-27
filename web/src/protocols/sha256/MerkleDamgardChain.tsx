import { Fragment, type ReactNode } from 'react';
import { Term } from '../../components/ui/Term';
import { formatHex32, popcount32, xorU32 } from '../../lib/bits';
import type { Sha256BlockTrace } from '../../lib/wasm';

interface MerkleDamgardChainProps {
  blocksA: Sha256BlockTrace[];
  blocksB: Sha256BlockTrace[] | null;
  selectedBlock: number;
  onSelectBlock: (index: number) => void;
  flippedByteIndex: number | null;
  pulseHandoff: boolean;
  children: ReactNode;
}

function countStateDiffBits(stateA: number[], stateB: number[] | undefined): number {
  if (!stateB) return 0;
  let total = 0;
  for (let i = 0; i < 8; i += 1) {
    total += popcount32(xorU32(stateA[i], stateB[i]));
  }
  return total;
}

/**
 * Outer Merkle-Damgard block loop container: renders the horizontal state-chaining
 * bar (H⁰ → Block 1 → H¹ → Block 2 → … → Digest) as the outer architectural frame
 * enclosing Stages 2–4 for the currently selected 64-byte block.
 */
export function MerkleDamgardChain({
  blocksA,
  blocksB,
  selectedBlock,
  onSelectBlock,
  flippedByteIndex,
  pulseHandoff,
  children,
}: MerkleDamgardChainProps) {
  const flippedBlockIdx = flippedByteIndex !== null ? Math.floor(flippedByteIndex / 64) : null;

  return (
    <section
      id="block-chain"
      className="scroll-mt-28 rounded-3xl border-2 border-indigo-500/35 bg-indigo-950/10 p-4 sm:p-6"
    >
      {/* Outer Loop Header */}
      <div className="mb-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-md bg-indigo-500/25 px-2 py-0.5 font-mono font-semibold text-indigo-200 ring-1 ring-indigo-400/40">
              Outer Loop
            </span>
            <h3 className="text-base font-semibold text-white">
              <Term id="merkle-damgard">Merkle–Damgård</Term> Block Compression Chain
            </h3>
            <span className="text-slate-400">
              (repeats Stages 2–4 sequentially for each of the {blocksA.length} × 64-byte{' '}
              {blocksA.length === 1 ? 'block' : 'blocks'})
            </span>
          </div>

          {blocksA.length > 1 && (
            <span className="font-mono text-[11px] text-indigo-300">
              Select a block below to inspect its inner Stages 2–4
            </span>
          )}
        </div>

        {/* Horizontal Chaining Flow */}
        <div className="flex items-center gap-2 overflow-x-auto pb-1.5">
          {/* Initial IV H^0 chip */}
          <div className="shrink-0 rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 font-mono text-[11px]">
            <div className="text-slate-300">
              <Term id="iv-h0">
                H<sup>0</sup>
              </Term>{' '}
              <span className="text-slate-500">(IV)</span>
            </div>
            <div className="mt-0.5 text-slate-200">{formatHex32(blocksA[0].initial_state[0])}…</div>
            <div className="text-[10px] text-slate-500">√2..√19</div>
          </div>

          {blocksA.map((blk, idx) => {
            const isSelected = idx === selectedBlock;
            const isLast = idx === blocksA.length - 1;
            const hasInputFlip = flippedBlockIdx === idx;
            const outDiffBits = blocksB
              ? countStateDiffBits(blk.output_state, blocksB[idx]?.output_state)
              : 0;
            const isTargetHandoff = pulseHandoff && isSelected && idx > 0;

            return (
              <Fragment key={blk.block_index}>
                <span
                  aria-hidden="true"
                  className={`shrink-0 font-mono text-sm ${
                    isTargetHandoff ? 'animate-pulse text-emerald-300' : 'text-slate-500'
                  }`}
                >
                  →
                </span>

                <button
                  type="button"
                  onClick={() => onSelectBlock(idx)}
                  className={`shrink-0 rounded-xl border px-3.5 py-2 text-left transition ${
                    isSelected
                      ? 'border-indigo-400 bg-indigo-500/25 text-white ring-2 ring-indigo-400/50 shadow-md'
                      : 'border-slate-800 bg-slate-900/85 text-slate-300 hover:border-slate-600 hover:bg-slate-900'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="font-semibold">Block {idx + 1}</span>
                    {hasInputFlip && (
                      <span className="rounded bg-rose-500/30 px-1.5 py-0.5 text-[9.5px] font-bold text-rose-200">
                        bit flip
                      </span>
                    )}
                  </div>
                  <div className="mt-0.5 font-mono text-[10px] text-slate-400">
                    Bytes {idx * 64}..{idx * 64 + 63}
                  </div>
                  <div className="mt-0.5 text-[10px] text-indigo-300">
                    {isSelected ? '▼ Open below' : 'Click to open'}
                  </div>
                </button>

                <span aria-hidden="true" className="shrink-0 font-mono text-sm text-slate-500">
                  →
                </span>

                {/* Chaining state H^(idx+1) chip */}
                <div
                  className={`shrink-0 rounded-xl border px-3 py-2 font-mono text-[11px] transition ${
                    isLast
                      ? 'border-emerald-500/50 bg-emerald-950/40 text-emerald-200'
                      : pulseHandoff && idx + 1 === selectedBlock
                        ? 'border-emerald-400 bg-emerald-500/20 text-emerald-100 ring-2 ring-emerald-400/60'
                        : outDiffBits > 0
                          ? 'border-rose-500/50 bg-rose-950/30 text-rose-100'
                          : 'border-slate-800 bg-slate-950/85 text-slate-300'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span>
                      H<sup>{idx + 1}</sup>
                      {isLast && ' Digest'}
                    </span>
                    {outDiffBits > 0 && (
                      <span className="rounded bg-rose-500/30 px-1 text-[9.5px] font-bold text-rose-200">
                        Δ{outDiffBits}
                      </span>
                    )}
                  </div>
                  <div className="mt-0.5">{formatHex32(blk.output_state[0])}…</div>
                  <div className="text-[10px] text-slate-500">
                    {isLast ? 'Final 256-bit hash' : `IV for Block ${idx + 2}`}
                  </div>
                </div>
              </Fragment>
            );
          })}
        </div>
      </div>

      {/* Inner Per-Block Workspace (Stages 2–4 enclosed inside the selected Block) */}
      <div className="rounded-2xl border border-indigo-400/25 bg-slate-950/60 p-4 sm:p-5">
        <div className="mb-5 flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/90 pb-3 text-xs">
          <div className="flex flex-wrap items-center gap-2 font-mono">
            <span className="rounded bg-indigo-500/20 px-2 py-0.5 font-semibold text-indigo-200">
              Inside Block {selectedBlock + 1} of {blocksA.length}
            </span>
            <span className="text-slate-400">
              Input state:{' '}
              <strong className="text-slate-200">
                H<sup>{selectedBlock}</sup>
              </strong>{' '}
              · Bytes {selectedBlock * 64}..{selectedBlock * 64 + 63} → Output state:{' '}
              <strong className="text-emerald-300">
                H<sup>{selectedBlock + 1}</sup>
              </strong>
            </span>
          </div>
          <span className="text-[11px] text-slate-500">Stages 2 → 3 → 4 run once per block</span>
        </div>

        <div className="space-y-6">{children}</div>
      </div>
    </section>
  );
}
