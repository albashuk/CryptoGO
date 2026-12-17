import { useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react';
import { GLOSSARY_TERMS } from '../../glossary/terms';

interface TermProps {
  id: string;
  children?: ReactNode;
  className?: string;
}

/**
 * Inline interactive glossary term with an accessible, viewport-clamped hover/focus popover.
 */
export function Term({ id, children, className = '' }: TermProps) {
  const entry = GLOSSARY_TERMS[id];
  const [open, setOpen] = useState(false);
  const [alignH, setAlignH] = useState<'center' | 'left' | 'right'>('center');
  const [placeBelow, setPlaceBelow] = useState(false);
  const wrapperRef = useRef<HTMLSpanElement | null>(null);
  const tooltipId = useId();

  useLayoutEffect(() => {
    if (!open || !wrapperRef.current) return;
    const rect = wrapperRef.current.getBoundingClientRect();
    const centerX = rect.left + rect.width / 2;
    const halfTooltip = 150;

    if (centerX < halfTooltip + 16) {
      setAlignH('left');
    } else if (window.innerWidth - centerX < halfTooltip + 16) {
      setAlignH('right');
    } else {
      setAlignH('center');
    }

    // Flip below trigger if too close to the top sticky header
    setPlaceBelow(rect.top < 170);
  }, [open]);

  if (!entry) {
    return <span className={className}>{children ?? id}</span>;
  }

  const horizontalClass =
    alignH === 'left'
      ? 'left-0'
      : alignH === 'right'
        ? 'right-0'
        : 'left-1/2 -translate-x-1/2';

  const verticalClass = placeBelow ? 'top-full mt-2' : 'bottom-full mb-2';

  return (
    <span
      ref={wrapperRef}
      className="relative inline-block"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        aria-describedby={open ? tooltipId : undefined}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((prev) => !prev);
        }}
        className={`inline-flex cursor-help items-center gap-1 rounded border-b border-dotted border-indigo-400/70 px-0.5 font-mono text-indigo-200 transition hover:border-indigo-300 hover:bg-indigo-500/15 hover:text-white ${className}`}
      >
        {children ?? entry.symbol ?? entry.title}
      </button>

      {open && (
        <span
          id={tooltipId}
          role="tooltip"
          className={`pointer-events-none absolute z-50 w-72 rounded-xl border border-slate-700 bg-slate-900/95 p-3 text-left shadow-2xl ring-1 ring-black/40 backdrop-blur ${horizontalClass} ${verticalClass}`}
        >
          <span className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold text-white">{entry.title}</span>
            {entry.symbol && (
              <span className="rounded bg-indigo-500/20 px-1.5 py-0.5 font-mono text-[11px] font-semibold text-indigo-200">
                {entry.symbol}
              </span>
            )}
          </span>
          {entry.formula && (
            <span className="mt-1.5 block rounded-md border border-slate-800 bg-slate-950 px-2 py-1 font-mono text-[11px] text-emerald-300">
              {entry.formula}
            </span>
          )}
          <span className="mt-1.5 block font-sans text-[11px] leading-relaxed text-slate-300">
            {entry.summary}
          </span>
        </span>
      )}
    </span>
  );
}
