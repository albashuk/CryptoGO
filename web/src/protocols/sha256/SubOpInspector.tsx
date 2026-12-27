import { formatHex32, rotr32, wordToBits32 } from '../../lib/bits';
import type { Sha256RoundTrace } from '../../lib/wasm';

export type InspectableSubOp = 'sigma1' | 'ch' | 'sigma0' | 'maj';

interface SubOpInspectorProps {
  op: InspectableSubOp;
  round: Sha256RoundTrace;
  onClose: () => void;
}

interface BitRow {
  label: string;
  word: number;
  colorClass?: string;
  highlightMode?: 'selector-e' | 'from-f' | 'from-g' | 'result';
}

function renderGroupedBits(
  bits: number[],
  eBits?: number[],
  mode?: BitRow['highlightMode'],
) {
  return (
    <div className="flex flex-wrap gap-x-2 font-mono text-[11px]">
      {[0, 1, 2, 3].map((byteIdx) => (
        <span key={byteIdx} className="inline-flex">
          {Array.from({ length: 8 }, (_, b) => {
            const idx = byteIdx * 8 + b;
            const bit = bits[idx];
            let cls = bit === 1 ? 'text-slate-100' : 'text-slate-600';

            if (mode === 'selector-e') {
              cls = bit === 1 ? 'font-bold text-amber-300' : 'font-bold text-sky-300';
            } else if (mode === 'from-f' && eBits) {
              cls = eBits[idx] === 1 ? 'rounded bg-amber-500/25 font-bold text-amber-200' : 'text-slate-700';
            } else if (mode === 'from-g' && eBits) {
              cls = eBits[idx] === 0 ? 'rounded bg-sky-500/25 font-bold text-sky-200' : 'text-slate-700';
            } else if (mode === 'result') {
              cls = bit === 1 ? 'font-bold text-emerald-300' : 'text-slate-500';
            }

            return (
              <span key={idx} className={`w-[9px] text-center ${cls}`}>
                {bit}
              </span>
            );
          })}
        </span>
      ))}
    </div>
  );
}

/**
 * Bit-level glass-box inspector for SHA-256 round sub-operations (Σ₁, Ch, Σ₀, Maj).
 */
export function SubOpInspector({ op, round, onClose }: SubOpInspectorProps) {
  const [a, b, c, , e, f, g] = round.input_state;

  let title = '';
  let subtitle = '';
  let rows: BitRow[] = [];
  let eBits: number[] | undefined;

  if (op === 'ch') {
    title = 'Bit-Level Breakdown: Ch(e, f, g) = (e ∧ f) ⊕ (¬e ∧ g)';
    subtitle = 'For each of the 32 bit columns: e = 1 picks f (amber), e = 0 picks g (sky).';
    eBits = wordToBits32(e);
    rows = [
      { label: 'e (select)', word: e, highlightMode: 'selector-e' },
      { label: 'f (if e=1)', word: f, highlightMode: 'from-f' },
      { label: 'g (if e=0)', word: g, highlightMode: 'from-g' },
      { label: 'Ch(e,f,g)', word: round.ch_efg, highlightMode: 'result' },
    ];
  } else if (op === 'maj') {
    title = 'Bit-Level Breakdown: Maj(a, b, c) = (a ∧ b) ⊕ (a ∧ c) ⊕ (b ∧ c)';
    subtitle = 'For each bit column, output is 1 when at least two of (a, b, c) are 1.';
    rows = [
      { label: 'a', word: a },
      { label: 'b', word: b },
      { label: 'c', word: c },
      { label: 'Maj(a,b,c)', word: round.maj_abc, highlightMode: 'result' },
    ];
  } else if (op === 'sigma1') {
    title = 'Bit-Level Breakdown: Σ₁(e) = ROTR⁶(e) ⊕ ROTR¹¹(e) ⊕ ROTR²⁵(e)';
    subtitle = 'Circularly rotates register e right by 6, 11, and 25 bits, then XORs all three.';
    rows = [
      { label: 'e', word: e },
      { label: 'ROTR⁶(e)', word: rotr32(e, 6) },
      { label: 'ROTR¹¹(e)', word: rotr32(e, 11) },
      { label: 'ROTR²⁵(e)', word: rotr32(e, 25) },
      { label: 'Σ₁(e) ⊕', word: round.sigma1_e, highlightMode: 'result' },
    ];
  } else {
    title = 'Bit-Level Breakdown: Σ₀(a) = ROTR²(a) ⊕ ROTR¹³(a) ⊕ ROTR²²(a)';
    subtitle = 'Circularly rotates register a right by 2, 13, and 22 bits, then XORs all three.';
    rows = [
      { label: 'a', word: a },
      { label: 'ROTR²(a)', word: rotr32(a, 2) },
      { label: 'ROTR¹³(a)', word: rotr32(a, 13) },
      { label: 'ROTR²²(a)', word: rotr32(a, 22) },
      { label: 'Σ₀(a) ⊕', word: round.sigma0_a, highlightMode: 'result' },
    ];
  }

  return (
    <div className="rounded-xl border border-indigo-400/45 bg-slate-950/95 p-4 shadow-lg">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="font-mono text-xs font-semibold text-indigo-200">{title}</div>
          <p className="mt-0.5 text-[11px] text-slate-400">{subtitle}</p>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-300 hover:border-slate-500 hover:text-white"
        >
          Close ✕
        </button>
      </div>

      <div className="space-y-1.5 overflow-x-auto">
        {rows.map((row, idx) => {
          const isLast = idx === rows.length - 1;
          return (
            <div
              key={row.label}
              className={`flex items-center gap-3 ${
                isLast ? 'border-t border-slate-800 pt-1.5' : ''
              }`}
            >
              <span className="w-24 shrink-0 font-mono text-[11px] text-slate-400">
                {row.label}
              </span>
              <span className="w-20 shrink-0 font-mono text-[11px] text-slate-300">
                {formatHex32(row.word)}
              </span>
              {renderGroupedBits(wordToBits32(row.word), eBits, row.highlightMode)}
            </div>
          );
        })}
      </div>
    </div>
  );
}
