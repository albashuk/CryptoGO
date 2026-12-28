import { useEffect, useMemo, useState, type KeyboardEvent } from 'react';
import { byteToBits8, formatByteHex } from '../../lib/bits';

interface BitFlipGridProps {
  bytes: Uint8Array;
  flippedBits: ReadonlySet<number>;
  onToggleBit: (bitIndex: number) => void;
  onClearFlips: () => void;
  /** Optional handler invoked when pressing ←/→ while exactly 1 bit is flipped. */
  onStepSingleBit?: (delta: number) => void;
  label: string;
  bytesPerPage?: number;
}

function printableAscii(byte: number): string | null {
  if (byte >= 0x20 && byte <= 0x7e) {
    return String.fromCharCode(byte);
  }
  return null;
}

/**
 * Paginated multi-bit byte-and-bit selector for differential inspection (Trace A ⊕ Trace B).
 * Displays both original and modified hex/ASCII values in each byte card header,
 * supports clicking any number of bits, and provides keyboard ← / → navigation.
 */
export function BitFlipGrid({
  bytes,
  flippedBits,
  onToggleBit,
  onClearFlips,
  onStepSingleBit,
  label,
  bytesPerPage = 16,
}: BitFlipGridProps) {
  const totalPages = Math.max(1, Math.ceil(bytes.length / bytesPerPage));

  const firstFlippedByte = useMemo(() => {
    if (flippedBits.size === 0) return null;
    let minBit = Number.POSITIVE_INFINITY;
    for (const b of flippedBits) {
      if (b < minBit) minBit = b;
    }
    return Number.isFinite(minBit) ? Math.floor(minBit / 8) : null;
  }, [flippedBits]);

  const [page, setPage] = useState<number>(() =>
    firstFlippedByte !== null ? Math.floor(firstFlippedByte / bytesPerPage) : 0,
  );

  const safePage = Math.min(page, totalPages - 1);

  useEffect(() => {
    if (page >= totalPages) {
      setPage(Math.max(0, totalPages - 1));
    }
  }, [page, totalPages]);

  // Follow single-bit stepping across page boundaries automatically
  useEffect(() => {
    if (flippedBits.size === 1 && firstFlippedByte !== null) {
      const targetPage = Math.floor(firstFlippedByte / bytesPerPage);
      if (targetPage !== safePage && targetPage < totalPages) {
        setPage(targetPage);
      }
    }
  }, [flippedBits.size, firstFlippedByte, bytesPerPage, safePage, totalPages]);

  const startByte = safePage * bytesPerPage;
  const endByte = Math.min(bytes.length, startByte + bytesPerPage);
  const visibleBytes = bytes.slice(startByte, endByte);

  const flippedOutsidePage = useMemo(() => {
    if (flippedBits.size === 0) return false;
    for (const bit of flippedBits) {
      const byteIdx = Math.floor(bit / 8);
      if (byteIdx < startByte || byteIdx >= endByte) {
        return true;
      }
    }
    return false;
  }, [flippedBits, startByte, endByte]);

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) {
      return;
    }
    if (e.key === 'ArrowLeft') {
      e.preventDefault();
      if (flippedBits.size === 1 && onStepSingleBit) {
        onStepSingleBit(-1);
      } else if (totalPages > 1) {
        setPage((p) => Math.max(0, p - 1));
      }
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      if (flippedBits.size === 1 && onStepSingleBit) {
        onStepSingleBit(1);
      } else if (totalPages > 1) {
        setPage((p) => Math.min(totalPages - 1, p + 1));
      }
    }
  };

  const singleBit = flippedBits.size === 1 ? Array.from(flippedBits)[0] : null;

  return (
    <div
      tabIndex={0}
      onKeyDown={handleKeyDown}
      className={`space-y-2.5 rounded-xl border p-3.5 transition focus:outline-none focus:ring-1 focus:ring-amber-400/50 ${
        flippedBits.size > 0
          ? 'border-amber-500/45 bg-amber-950/15'
          : 'border-slate-800/90 bg-slate-950/60'
      }`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-slate-200">{label}</span>
          <span className="font-mono text-[11px] text-slate-400">
            {bytes.length} B ({bytes.length * 8} bits)
          </span>
          {flippedBits.size > 0 && (
            <span className="rounded-full border border-amber-400/50 bg-amber-500/15 px-2 py-0.5 font-mono text-[10.5px] text-amber-200">
              {singleBit !== null
                ? `1 bit flipped (#${singleBit}: B[${Math.floor(singleBit / 8)}] bit ${singleBit % 8})`
                : `${flippedBits.size} bits flipped`}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {flippedOutsidePage && firstFlippedByte !== null && (
            <button
              type="button"
              onClick={() => setPage(Math.floor(firstFlippedByte / bytesPerPage))}
              className="rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[10.5px] text-amber-200 transition hover:bg-amber-500/30"
            >
              Jump to B[{firstFlippedByte}]
            </button>
          )}
          {flippedBits.size > 0 && (
            <button
              type="button"
              onClick={onClearFlips}
              className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-200 transition hover:border-amber-400/60 hover:text-white"
            >
              Clear Flips ({flippedBits.size})
            </button>
          )}
          <div className="inline-flex items-center gap-1 font-mono text-[11px]">
            <button
              type="button"
              disabled={safePage === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-slate-200 transition hover:border-amber-400/60 disabled:cursor-not-allowed disabled:opacity-40"
            >
              ← Prev
            </button>
            <span className="px-1.5 text-slate-400">
              {bytes.length === 0
                ? '0 B'
                : `B${startByte}–${endByte - 1} (${safePage + 1}/${totalPages})`}
            </span>
            <button
              type="button"
              disabled={safePage >= totalPages - 1}
              onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
              className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-slate-200 transition hover:border-amber-400/60 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Next →
            </button>
          </div>
        </div>
      </div>

      {bytes.length === 0 ? (
        <p className="font-mono text-[11px] text-slate-500">
          Empty byte buffer (0 bits) — enter or load a non-empty value to toggle individual bits.
        </p>
      ) : (
        <div className="grid gap-2 [grid-template-columns:repeat(auto-fill,minmax(185px,1fr))]">
          {Array.from(visibleBytes).map((origByte, idx) => {
            const byteIdx = startByte + idx;
            const bits = byteToBits8(origByte);

            let modByte = origByte;
            let flippedInByte = 0;
            for (let bitOffset = 0; bitOffset < 8; bitOffset += 1) {
              if (flippedBits.has(byteIdx * 8 + bitOffset)) {
                modByte ^= 1 << (7 - bitOffset);
                flippedInByte += 1;
              }
            }

            const origAscii = printableAscii(origByte);
            const modAscii = printableAscii(modByte);
            const byteHasFlip = flippedInByte > 0;

            return (
              <div
                key={byteIdx}
                className={`rounded-lg border px-2.5 py-2 transition ${
                  byteHasFlip
                    ? 'border-amber-400/60 bg-amber-950/25'
                    : 'border-slate-800 bg-slate-900/60'
                }`}
              >
                <div className="mb-1.5 flex items-center justify-between gap-1 font-mono text-[10.5px]">
                  <span className="truncate text-slate-400">
                    B[{byteIdx}]{' '}
                    {byteHasFlip ? (
                      <>
                        <span className="text-slate-500 line-through">
                          {formatByteHex(origByte)}
                        </span>
                        <span className="mx-0.5 text-slate-500">→</span>
                        <span className="font-semibold text-amber-300">
                          {formatByteHex(modByte)}
                        </span>
                      </>
                    ) : (
                      <span className="text-slate-200">0x{formatByteHex(origByte)}</span>
                    )}
                  </span>
                  {byteHasFlip ? (
                    <span className="shrink-0 text-[10px] text-amber-200">
                      {origAscii ? `'${origAscii}'` : '·'}→{modAscii ? `'${modAscii}'` : '·'}
                    </span>
                  ) : (
                    origAscii && (
                      <span className="shrink-0 text-sky-300/90">&apos;{origAscii}&apos;</span>
                    )
                  )}
                </div>

                <div className="flex gap-0.5">
                  {bits.map((bit, bitOffset) => {
                    const globalBit = byteIdx * 8 + bitOffset;
                    const isFlipped = flippedBits.has(globalBit);
                    const displayBit = isFlipped ? bit ^ 1 : bit;
                    return (
                      <button
                        key={bitOffset}
                        type="button"
                        onClick={() => onToggleBit(globalBit)}
                        title={`Click to ${isFlipped ? 'restore' : 'flip'} bit #${globalBit} (B[${byteIdx}], bit ${bitOffset})`}
                        className={`flex-1 rounded py-1 font-mono text-[11px] font-semibold transition ${
                          isFlipped
                            ? 'bg-amber-400 text-slate-950 ring-1 ring-amber-200'
                            : bit === 1
                              ? 'bg-slate-800 text-sky-200 hover:bg-amber-500/30 hover:text-amber-100'
                              : 'bg-slate-950 text-slate-400 hover:bg-amber-500/30 hover:text-amber-100'
                        }`}
                      >
                        {displayBit}
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
