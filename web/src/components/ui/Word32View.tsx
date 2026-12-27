import { useState, type ReactNode } from 'react';
import { formatHex32, popcount32, wordToBits32, xorU32 } from '../../lib/bits';

interface Word32ViewProps {
  label?: ReactNode;
  sublabel?: ReactNode;
  value: number;
  /** Optional comparison value from Trace B (Avalanche / Bit-Flip mode). */
  altValue?: number;
  accent?: 'slate' | 'sky' | 'amber' | 'indigo' | 'emerald' | 'violet';
  compact?: boolean;
  showBits?: boolean;
}

const ACCENT_STYLES: Record<
  NonNullable<Word32ViewProps['accent']>,
  { border: string; bitOn: string; labelText: string }
> = {
  slate: {
    border: 'border-slate-800 bg-slate-900/75',
    bitOn: 'bg-slate-400',
    labelText: 'text-slate-300',
  },
  sky: {
    border: 'border-sky-500/35 bg-sky-950/30',
    bitOn: 'bg-sky-400',
    labelText: 'text-sky-300',
  },
  amber: {
    border: 'border-amber-500/35 bg-amber-950/30',
    bitOn: 'bg-amber-400',
    labelText: 'text-amber-300',
  },
  indigo: {
    border: 'border-indigo-500/35 bg-indigo-950/30',
    bitOn: 'bg-indigo-400',
    labelText: 'text-indigo-300',
  },
  emerald: {
    border: 'border-emerald-500/35 bg-emerald-950/30',
    bitOn: 'bg-emerald-400',
    labelText: 'text-emerald-300',
  },
  violet: {
    border: 'border-violet-500/35 bg-violet-950/30',
    bitOn: 'bg-violet-400',
    labelText: 'text-violet-300',
  },
};

/**
 * Displays a 32-bit unsigned word in hex alongside a 32-bit micro-strip,
 * automatically highlighting flipped nibbles and bits when `altValue` is provided.
 */
export function Word32View({
  label,
  sublabel,
  value,
  altValue,
  accent = 'slate',
  compact = false,
  showBits = true,
}: Word32ViewProps) {
  const [expandBinary, setExpandBinary] = useState(false);

  const hasDiffMode = altValue !== undefined;
  const diffMask = hasDiffMode ? xorU32(value, altValue) : 0;
  const diffBitsCount = hasDiffMode ? popcount32(diffMask) : 0;

  const hexA = formatHex32(value);
  const hexB = hasDiffMode ? formatHex32(altValue) : null;
  const bitsA = wordToBits32(value);
  const diffBits = hasDiffMode ? wordToBits32(diffMask) : null;

  const style = ACCENT_STYLES[accent];
  const cardBorder =
    diffBitsCount > 0 ? 'border-rose-500/60 bg-rose-950/25 shadow-[0_0_14px_rgba(244,63,94,0.12)]' : style.border;

  return (
    <div
      onClick={() => setExpandBinary((prev) => !prev)}
      title="Click to toggle 32-bit binary digits"
      className={`cursor-pointer rounded-xl border transition ${cardBorder} ${
        compact ? 'px-2.5 py-1.5' : 'px-3 py-2'
      }`}
    >
      <div className="flex items-center justify-between gap-2">
        {label && (
          <div className="flex items-baseline gap-1.5">
            <span className={`font-mono text-xs font-semibold ${style.labelText}`}>{label}</span>
            {sublabel && <span className="font-mono text-[10px] text-slate-500">{sublabel}</span>}
          </div>
        )}

        <div className="ml-auto flex items-center gap-1.5 font-mono text-xs">
          <span className="tracking-wide">
            {Array.from({ length: 8 }, (_, idx) => {
              const ch = hexA[idx];
              const changed = hexB !== null && hexB[idx] !== ch;
              return (
                <span key={idx}>
                  {idx === 4 && <span className="text-slate-600">_</span>}
                  <span
                    className={
                      changed
                        ? 'rounded bg-rose-500/30 px-0.5 font-bold text-rose-200'
                        : 'text-slate-100'
                    }
                  >
                    {ch}
                  </span>
                </span>
              );
            })}
          </span>

          {hasDiffMode && (
            <span
              className={`rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                diffBitsCount > 0
                  ? 'bg-rose-500/25 text-rose-200 ring-1 ring-rose-400/40'
                  : 'bg-slate-800 text-slate-500'
              }`}
            >
              {diffBitsCount > 0 ? `Δ${diffBitsCount}` : 'Δ0'}
            </span>
          )}
        </div>
      </div>

      {showBits && (
        <div className="mt-1.5 flex items-center gap-1">
          {[0, 1, 2, 3].map((byteIdx) => (
            <div key={byteIdx} className="grid flex-1 grid-cols-8 gap-px">
              {Array.from({ length: 8 }, (_, bitInByte) => {
                const idx = byteIdx * 8 + bitInByte;
                const bit = bitsA[idx];
                const changed = diffBits ? diffBits[idx] === 1 : false;

                let cellClass = bit === 1 ? style.bitOn : 'bg-slate-800';
                if (hasDiffMode) {
                  if (changed) {
                    cellClass = 'bg-rose-500 shadow-[0_0_5px_rgba(244,63,94,0.85)]';
                  } else {
                    cellClass = bit === 1 ? 'bg-slate-500/70' : 'bg-slate-800/70';
                  }
                }

                return <span key={idx} className={`h-1.5 rounded-[1px] ${cellClass}`} />;
              })}
            </div>
          ))}
        </div>
      )}

      {expandBinary && (
        <div className="mt-2 border-t border-slate-800/80 pt-1.5 font-mono text-[10.5px] leading-tight">
          <div className="flex flex-wrap gap-x-2 text-slate-300">
            {[0, 1, 2, 3].map((byteIdx) => (
              <span key={byteIdx}>
                {Array.from({ length: 8 }, (_, b) => {
                  const idx = byteIdx * 8 + b;
                  const changed = diffBits ? diffBits[idx] === 1 : false;
                  return (
                    <span
                      key={idx}
                      className={changed ? 'font-bold text-rose-300 underline' : undefined}
                    >
                      {bitsA[idx]}
                    </span>
                  );
                })}
              </span>
            ))}
          </div>
          {hexB && diffBitsCount > 0 && (
            <div className="mt-1 text-[10px] text-rose-300/90">
              Modified: 0x{hexB.slice(0, 4)}_{hexB.slice(4)} ({diffBitsCount}/32 bits flipped)
            </div>
          )}
        </div>
      )}
    </div>
  );
}
