import { useEffect, useState, type KeyboardEvent } from 'react';
import { byteToBits8, formatByteHex } from '../../lib/bits';

interface BitFlipGridProps {
  bytes: Uint8Array;
  flipBit: number | null;
  onFlipBit: (bitIndex: number | null) => void;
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
 * Paginated byte-and-bit selector for 1-bit avalanche testing (Trace A ⊕ Trace B).
 * Supports always-visible Prev/Next navigation and left/right arrow keyboard pagination.
 */
export function BitFlipGrid({
  bytes,
  flipBit,
  onFlipBit,
  label,
  bytesPerPage = 16,
}: BitFlipGridProps) {
  const [page, setPage] = useState(0);
  const totalPages = Math.max(1, Math.ceil(bytes.length / bytesPerPage));
  const safePage = Math.min(page, totalPages - 1);

  useEffect(() => {
    if (page >= totalPages) {
      setPage(Math.max(0, totalPages - 1));
    }
  }, [page, totalPages]);

  const startByte = safePage * bytesPerPage;
  const endByte = Math.min(bytes.length, startByte + bytesPerPage);
  const visibleBytes = bytes.slice(startByte, endByte);

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (totalPages <= 1) return;
    if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setPage((p) => Math.max(0, p - 1));
    } else if (e.key === 'ArrowRight') {
      e.preventDefault();
      setPage((p) => Math.min(totalPages - 1, p + 1));
    }
  };

  return (
    <div
      tabIndex={totalPages > 1 ? 0 : undefined}
      onKeyDown={handleKeyDown}
      className="space-y-2.5 rounded-xl border border-slate-800/90 bg-slate-950/60 p-3.5 focus:outline-none focus:ring-1 focus:ring-amber-400/50"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-slate-200">{label}</span>
          <span className="font-mono text-[11px] text-slate-400">
            {bytes.length} B ({bytes.length * 8} bits)
          </span>
          {flipBit !== null && (
            <span className="rounded-full border border-amber-400/50 bg-amber-500/15 px-2 py-0.5 font-mono text-[10.5px] text-amber-200">
              Flipped bit #{flipBit} (byte {Math.floor(flipBit / 8)}, bit {flipBit % 8})
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          {flipBit !== null && (
            <button
              type="button"
              onClick={() => onFlipBit(null)}
              className="rounded-md border border-slate-700 bg-slate-800 px-2 py-1 font-mono text-[11px] text-slate-300 transition hover:border-amber-400/60 hover:text-white"
            >
              Clear Flip
            </button>
          )}
          <div className="inline-flex items-center gap-1 font-mono text-[11px]">
            <button
              type="button"
              disabled={safePage === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-slate-200 transition hover:border-indigo-400/60 disabled:cursor-not-allowed disabled:opacity-40"
            >
              ← Prev
            </button>
            <span className="px-1.5 text-slate-400">
              {bytes.length === 0
                ? '0 bytes'
                : `B${startByte}–${endByte - 1} (${safePage + 1}/${totalPages})`}
            </span>
            <button
              type="button"
              disabled={safePage >= totalPages - 1}
              onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
              className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-slate-200 transition hover:border-indigo-400/60 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Next →
            </button>
          </div>
        </div>
      </div>

      {bytes.length === 0 ? (
        <p className="font-mono text-[11px] text-slate-500">
          Empty byte buffer (0 bits) — type or load a non-empty value to flip an individual bit.
        </p>
      ) : (
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {Array.from(visibleBytes).map((byte, idx) => {
            const byteIdx = startByte + idx;
            const bits = byteToBits8(byte);
            const ascii = printableAscii(byte);
            const byteHasFlip = flipBit !== null && Math.floor(flipBit / 8) === byteIdx;

            return (
              <div
                key={byteIdx}
                className={`rounded-lg border px-2.5 py-2 transition ${
                  byteHasFlip
                    ? 'border-amber-400/60 bg-amber-950/25'
                    : 'border-slate-800 bg-slate-900/60'
                }`}
              >
                <div className="mb-1.5 flex items-center justify-between font-mono text-[10.5px]">
                  <span className="text-slate-400">
                    B[{byteIdx}] <span className="text-slate-200">0x{formatByteHex(byte)}</span>
                  </span>
                  {ascii && <span className="text-sky-300/90">&apos;{ascii}&apos;</span>}
                </div>
                <div className="flex gap-0.5">
                  {bits.map((bit, bitOffset) => {
                    const globalBit = byteIdx * 8 + bitOffset;
                    const isFlipped = flipBit === globalBit;
                    const displayBit = isFlipped ? bit ^ 1 : bit;
                    return (
                      <button
                        key={bitOffset}
                        type="button"
                        onClick={() => onFlipBit(isFlipped ? null : globalBit)}
                        title={`Click to ${isFlipped ? 'unflip' : 'flip'} bit #${globalBit} (byte ${byteIdx}, bit ${bitOffset})`}
                        className={`flex-1 rounded py-1 font-mono text-[11px] font-semibold transition ${
                          isFlipped
                            ? 'bg-amber-400 text-slate-950 ring-1 ring-amber-200'
                            : bit === 1
                              ? 'bg-slate-800 text-indigo-200 hover:bg-amber-500/30 hover:text-amber-100'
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
