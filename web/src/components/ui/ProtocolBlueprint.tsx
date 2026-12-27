export interface BlueprintStep {
  id: string;
  badge: string;
  title: string;
  io: string;
  summary: string;
  accent?: 'sky' | 'indigo' | 'amber' | 'emerald' | 'violet';
}

interface ProtocolBlueprintProps {
  title?: string;
  subtitle?: string;
  steps: BlueprintStep[];
}

const ACCENT_BADGE: Record<NonNullable<BlueprintStep['accent']>, string> = {
  sky: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  indigo: 'bg-indigo-500/20 text-indigo-300 border-indigo-500/40',
  amber: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  emerald: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
  violet: 'bg-violet-500/20 text-violet-300 border-violet-500/40',
};

/**
 * High-level executive overview & jump-to-stage table of contents shown at the top
 * of a protocol playground so readers grasp the pipeline before inspecting details.
 */
export function ProtocolBlueprint({
  title = 'Protocol Blueprint',
  subtitle = 'High-level pipeline overview — click any stage to jump straight to it.',
  steps,
}: ProtocolBlueprintProps) {
  const scrollToStage = (id: string) => {
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  return (
    <section className="rounded-2xl border border-slate-800/90 bg-slate-900/50 p-4">
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">{title}</h3>
        <span className="text-[11px] text-slate-500">{subtitle}</span>
      </div>

      <div
        className={`grid gap-2.5 ${
          steps.length === 3
            ? 'md:grid-cols-3'
            : steps.length === 2
              ? 'md:grid-cols-2'
              : 'md:grid-cols-2 lg:grid-cols-4'
        }`}
      >
        {steps.map((step, idx) => {
          const badgeClass = ACCENT_BADGE[step.accent ?? 'indigo'];
          return (
            <button
              key={step.id}
              type="button"
              onClick={() => scrollToStage(step.id)}
              className="group relative flex flex-col items-start gap-1.5 rounded-xl border border-slate-800 bg-slate-950/75 p-3 text-left transition hover:border-indigo-400/60 hover:bg-slate-900/90"
            >
              <div className="flex w-full items-center justify-between gap-2">
                <span
                  className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${badgeClass}`}
                >
                  {step.badge}
                </span>
                <span className="font-mono text-[10px] text-slate-500 group-hover:text-indigo-300">
                  {idx < steps.length - 1 ? '→' : '↓'}
                </span>
              </div>
              <div className="text-xs font-semibold text-white">{step.title}</div>
              <div className="font-mono text-[10.5px] text-indigo-300/90">{step.io}</div>
              <p className="text-[11px] leading-relaxed text-slate-400">{step.summary}</p>
            </button>
          );
        })}
      </div>
    </section>
  );
}
