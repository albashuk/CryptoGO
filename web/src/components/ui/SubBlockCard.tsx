import type { ReactNode } from 'react';

interface SubBlockCardProps {
  protocolCode: string;
  protocolName: string;
  title: ReactNode;
  formula?: ReactNode;
  accent?: 'sky' | 'indigo' | 'amber' | 'emerald' | 'violet';
  actionLabel: string;
  onInspect: () => void;
  children?: ReactNode;
}

const ACCENT_STYLES: Record<
  NonNullable<SubBlockCardProps['accent']>,
  {
    border: string;
    bg: string;
    badge: string;
    button: string;
  }
> = {
  sky: {
    border: 'border-sky-500/40',
    bg: 'bg-sky-950/20',
    badge: 'bg-sky-500/20 text-sky-200 border-sky-400/40',
    button: 'border-sky-400/60 bg-sky-500/20 text-sky-100 hover:bg-sky-500/35',
  },
  indigo: {
    border: 'border-indigo-500/40',
    bg: 'bg-indigo-950/20',
    badge: 'bg-indigo-500/20 text-indigo-200 border-indigo-400/40',
    button: 'border-indigo-400/60 bg-indigo-500/20 text-indigo-100 hover:bg-indigo-500/35',
  },
  amber: {
    border: 'border-amber-500/40',
    bg: 'bg-amber-950/20',
    badge: 'bg-amber-500/20 text-amber-200 border-amber-400/40',
    button: 'border-amber-400/60 bg-amber-500/20 text-amber-100 hover:bg-amber-500/35',
  },
  emerald: {
    border: 'border-emerald-500/40',
    bg: 'bg-emerald-950/20',
    badge: 'bg-emerald-500/20 text-emerald-200 border-emerald-400/40',
    button: 'border-emerald-400/60 bg-emerald-500/20 text-emerald-100 hover:bg-emerald-500/35',
  },
  violet: {
    border: 'border-violet-500/40',
    bg: 'bg-violet-950/20',
    badge: 'bg-violet-500/20 text-violet-200 border-violet-400/40',
    button: 'border-violet-400/60 bg-violet-500/20 text-violet-100 hover:bg-violet-500/35',
  },
};

/**
 * Interactive embedded cryptographic sub-primitive card that drills down into the
 * child protocol's live playground pre-populated with exact intermediate bytes.
 */
export function SubBlockCard({
  protocolCode,
  protocolName,
  title,
  formula,
  accent = 'indigo',
  actionLabel,
  onInspect,
  children,
}: SubBlockCardProps) {
  const styles = ACCENT_STYLES[accent];
  return (
    <div className={`rounded-xl border ${styles.border} ${styles.bg} p-4 space-y-3`}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${styles.badge}`}
            >
              {protocolCode} {protocolName}
            </span>
            <span className="text-xs font-semibold text-white">{title}</span>
          </div>
          {formula && <div className="font-mono text-[11px] text-slate-300">{formula}</div>}
        </div>

        <button
          type="button"
          onClick={onInspect}
          className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-mono text-xs font-semibold transition ${styles.button}`}
        >
          <span>{actionLabel}</span>
          <span aria-hidden="true">→</span>
        </button>
      </div>

      {children}
    </div>
  );
}
