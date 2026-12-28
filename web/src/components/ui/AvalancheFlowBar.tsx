export interface AvalancheStageStat {
  id: string;
  label: string;
  sublabel?: string;
  changedBits: number;
  totalBits: number;
  stageAnchor?: string;
}

interface AvalancheFlowBarProps {
  title?: string;
  stages: AvalancheStageStat[];
}

/**
 * Horizontal propagation bar showing how a bit delta travels across protocol stages
 * (e.g., 1 bit in input -> 0% in unchanged stages -> ~50% avalanche after compression).
 */
export function AvalancheFlowBar({
  title = 'Differential Propagation Across Stages (Trace A ⊕ Trace B)',
  stages,
}: AvalancheFlowBarProps) {
  const jumpTo = (anchor?: string) => {
    if (!anchor) return;
    document.getElementById(anchor)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <section className="rounded-2xl border border-amber-500/35 bg-amber-950/15 p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="font-semibold text-amber-200">{title}</span>
        <span className="font-mono text-[11px] text-slate-400">
          Ideal cryptographic avalanche ≈ 50% flipped bits
        </span>
      </div>

      <div
        className={`grid gap-2 sm:grid-cols-2 ${
          stages.length === 4
            ? 'lg:grid-cols-4'
            : stages.length === 3
              ? 'lg:grid-cols-3'
              : 'md:grid-cols-3 lg:grid-cols-5'
        }`}
      >
        {stages.map((stage, idx) => {
          const pct = stage.totalBits > 0 ? (stage.changedBits / stage.totalBits) * 100 : 0;
          const isZero = stage.changedBits === 0;
          const isAvalanche = pct >= 25;

          return (
            <button
              key={stage.id}
              type="button"
              onClick={() => jumpTo(stage.stageAnchor)}
              className={`group flex flex-col justify-between gap-2 rounded-xl border p-2.5 text-left transition ${
                isAvalanche
                  ? 'border-amber-400/50 bg-slate-950/80 hover:border-amber-300'
                  : !isZero
                    ? 'border-amber-500/35 bg-slate-950/70 hover:border-amber-400/60'
                    : 'border-slate-800 bg-slate-950/50 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-1">
                <span className="font-mono text-[10.5px] font-semibold text-slate-200">
                  {stage.label}
                </span>
                {idx < stages.length - 1 && (
                  <span className="font-mono text-[10px] text-slate-600">→</span>
                )}
              </div>

              <div className="space-y-1">
                <div className="flex items-baseline justify-between gap-1 font-mono text-[11px]">
                  <span
                    className={
                      isZero
                        ? 'text-slate-500'
                        : isAvalanche
                          ? 'font-semibold text-amber-300'
                          : 'text-amber-200'
                    }
                  >
                    {stage.changedBits} / {stage.totalBits} b
                  </span>
                  <span className="text-[10px] text-slate-400">{pct.toFixed(1)}%</span>
                </div>

                {/* Progress bar with 50% ideal-avalanche reference tick */}
                <div className="relative h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className={`h-full rounded-full transition-all ${
                      isZero ? 'bg-slate-700' : 'bg-amber-400'
                    }`}
                    style={{
                      width: `${isZero ? 0 : Math.max(3, Math.min(100, pct))}%`,
                    }}
                  />
                  <div
                    aria-hidden="true"
                    title="50% ideal avalanche marker"
                    className="absolute top-0 left-1/2 h-full w-px bg-slate-400/50"
                  />
                </div>

                {stage.sublabel && (
                  <div className="truncate font-mono text-[10px] text-slate-400">
                    {stage.sublabel}
                  </div>
                )}
              </div>
            </button>
          );
        })}
      </div>
    </section>
  );
}
