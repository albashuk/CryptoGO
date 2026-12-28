import { useState, type ReactNode } from 'react';
import { byteToBits8, countDiffBitsBytes, formatByteHex, popcount32 } from '../../lib/bits';

export type ByteCellRole = 'default' | 'sky' | 'indigo' | 'violet' | 'amber' | 'emerald' | 'muted' | 'truncated';

interface ByteDiffGridProps {
  bytesA: Uint8Array | readonly number[];
  bytesB?: Uint8Array | readonly number[] | null;
  label?: ReactNode;
  /** Default view when `bytesB` is present: show Trace A hex, Trace B hex, or XOR mask hex. */
  defaultDisplay?: 'a' | 'b' | 'xor';
  /** Number of columns on wider screens (8 or 16). */
  columns?: 8 | 16;
  selectedIndex?: number;
  onByteClick?: (index: number) => void;
  getCellRole?: (index: number) => ByteCellRole;
  /** Optional action button(s) rendered in the right side of the header (e.g., Copy Hex). */
  headerRight?: ReactNode;
}

const ROLE_STYLES: Record<ByteCellRole, string> = {
  default: 'border-slate-800 bg-slate-900/75 text-slate-200',
  sky: 'border-sky-500/35 bg-sky-950/30 text-sky-200',
  indigo: 'border-indigo-500/35 bg-indigo-950/30 text-indigo-200',
  violet: 'border-violet-500/35 bg-violet-950/30 text-violet-200',
  amber: 'border-amber-500/35 bg-amber-950/25 text-amber-200',
  emerald: 'border-emerald-500/35 bg-emerald-950/25 text-emerald-200',
  muted: 'border-slate-800/80 bg-slate-950/65 text-slate-500',
  truncated: 'border-slate-800/60 bg-slate-950/45 text-slate-600 line-through',
};

/**
 * Displays a byte buffer as calm hex chips with an 8-segment micro-bit-bar along the
 * bottom edge of every byte when comparing `Trace A` against `Trace B`.
 *
 * Avoids the "95% solid red bytes" visual dissonance during ~50% avalanche by keeping
 * hex characters cleanly readable while illuminating only the exact flipped bits in amber.
 */
export function ByteDiffGrid({
  bytesA,
  bytesB,
  label,
  defaultDisplay = 'b',
  columns = 16,
  selectedIndex,
  onByteClick,
  getCellRole,
  headerRight,
}: ByteDiffGridProps) {
  const [displayMode, setDisplayMode] = useState<'a' | 'b' | 'xor'>(defaultDisplay);
  const hasDiff = bytesB !== null && bytesB !== undefined && bytesB.length === bytesA.length;

  const totalBits = bytesA.length * 8;
  const diffBitsTotal = hasDiff ? countDiffBitsBytes(bytesA, bytesB) : 0;
  const diffPct = totalBits > 0 ? (diffBitsTotal / totalBits) * 100 : 0;

  const gridClass = columns === 8 ? 'grid-cols-8' : 'grid-cols-8 sm:grid-cols-16';

  return (
    <div className="space-y-2">
      {(label || hasDiff || headerRight) && (
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            {label && <span className="font-semibold text-slate-200">{label}</span>}
            {hasDiff && (
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[10.5px] ${
                  diffBitsTotal > 0
                    ? 'border-amber-400/50 bg-amber-500/15 text-amber-200'
                    : 'border-slate-700 bg-slate-800/80 text-slate-400'
                }`}
              >
                <span>
                  Δ {diffBitsTotal} / {totalBits} bits ({diffPct.toFixed(1)}%)
                </span>
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {hasDiff && (
              <div className="inline-flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 font-mono text-[10.5px]">
                {(['a', 'b', 'xor'] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setDisplayMode(mode)}
                    className={`rounded px-1.5 py-0.5 transition ${
                      displayMode === mode
                        ? 'bg-amber-500/25 text-amber-100'
                        : 'text-slate-400 hover:text-white'
                    }`}
                  >
                    {mode === 'a' ? 'Trace A' : mode === 'b' ? 'Trace B' : 'A ⊕ B'}
                  </button>
                ))}
              </div>
            )}
            {headerRight}
          </div>
        </div>
      )}

      <div className={`grid gap-1 ${gridClass}`}>
        {Array.from(bytesA).map((byteA, idx) => {
          const byteB = hasDiff ? bytesB[idx] : byteA;
          const xorByte = (byteA ^ byteB) & 0xff;
          const xorBits = byteToBits8(xorByte);
          const changedCount = popcount32(xorByte);
          const isSelected = selectedIndex === idx;
          const role = getCellRole ? getCellRole(idx) : 'default';

          const displayByte = !hasDiff
            ? byteA
            : displayMode === 'a'
              ? byteA
              : displayMode === 'b'
                ? byteB
                : xorByte;

          const tooltip = hasDiff
            ? `B[${idx}]: A=0x${formatByteHex(byteA)} (${byteToBits8(byteA).join('')}) → B=0x${formatByteHex(byteB)} (${byteToBits8(byteB).join('')}) · Δ ${changedCount}/8 bits`
            : `B[${idx}] = 0x${formatByteHex(byteA)} (${byteToBits8(byteA).join('')})`;

          const baseStyle = ROLE_STYLES[role];
          const borderOverride = isSelected
            ? 'border-white ring-1 ring-white/60 bg-slate-800 text-white'
            : hasDiff && changedCount > 0 && role !== 'truncated'
              ? 'border-amber-500/45 bg-slate-900/90 text-amber-100'
              : baseStyle;

          const Tag = onByteClick ? 'button' : 'div';

          return (
            <Tag
              key={idx}
              type={onByteClick ? 'button' : undefined}
              onClick={onByteClick ? () => onByteClick(idx) : undefined}
              title={tooltip}
              className={`flex flex-col overflow-hidden rounded border transition ${borderOverride} ${
                onByteClick ? 'cursor-pointer hover:border-amber-400/80' : ''
              }`}
            >
              <span className="px-0.5 py-0.5 text-center font-mono text-[11px] leading-tight">
                {formatByteHex(displayByte)}
              </span>

              {hasDiff && (
                <span
                  aria-hidden="true"
                  className="flex h-[4px] w-full gap-[1px] bg-slate-950/90 px-[1px] pb-[1px]"
                >
                  {xorBits.map((bit, bitIdx) => (
                    <span
                      key={bitIdx}
                      className={`flex-1 rounded-[0.5px] ${
                        bit === 1
                          ? role === 'truncated'
                            ? 'bg-amber-400/40'
                            : 'bg-amber-400'
                          : 'bg-slate-800/80'
                      }`}
                    />
                  ))}
                </span>
              )}
            </Tag>
          );
        })}
      </div>
    </div>
  );
}
