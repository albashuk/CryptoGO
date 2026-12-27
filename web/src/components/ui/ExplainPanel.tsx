import { useState, type ReactNode } from 'react';

interface ExplainPanelProps {
  title: string;
  specRef?: string;
  specUrl?: string;
  children: ReactNode;
  rustCode?: string;
  rustSourcePath?: string;
}

const REPO_BLOB_BASE = 'https://github.com/albashuk/CryptoGO/blob/main/';

/**
 * Collapsible progressive-disclosure drawer pairing prose/math explanation
 * with the clean reference Rust implementation from `crates/crypto-core`.
 */
export function ExplainPanel({
  title,
  specRef,
  specUrl,
  children,
  rustCode,
  rustSourcePath,
}: ExplainPanelProps) {
  const [tab, setTab] = useState<'concept' | 'rust'>('concept');
  const [copied, setCopied] = useState(false);

  const copyCode = async () => {
    if (!rustCode) return;
    await navigator.clipboard.writeText(rustCode);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <details className="group rounded-xl border border-slate-800/90 bg-slate-950/60">
      <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-2.5 text-xs select-none">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex h-5 w-5 items-center justify-center rounded bg-slate-800 font-mono text-[11px] text-indigo-300 transition group-open:rotate-90">
            ▸
          </span>
          <span className="font-medium text-slate-200 group-hover:text-white">{title}</span>
          {specRef &&
            (specUrl ? (
              <a
                href={specUrl}
                target="_blank"
                rel="noreferrer"
                onClick={(e) => e.stopPropagation()}
                className="rounded bg-slate-800/90 px-1.5 py-0.5 font-mono text-[10px] text-indigo-300 transition hover:bg-indigo-500/20 hover:text-indigo-200"
              >
                {specRef} ↗
              </a>
            ) : (
              <span className="rounded bg-slate-800/90 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                {specRef}
              </span>
            ))}
        </div>
        <span className="font-mono text-[11px] text-slate-400 group-hover:text-indigo-300">
          {rustCode ? 'Explanation & Code' : 'Explanation'}
        </span>
      </summary>

      <div className="border-t border-slate-800/80 p-4 text-xs">
        {rustCode && (
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="inline-flex rounded-lg border border-slate-800 bg-slate-900 p-0.5">
              <button
                type="button"
                onClick={() => setTab('concept')}
                className={`rounded-md px-2.5 py-1 font-medium transition ${
                  tab === 'concept'
                    ? 'bg-indigo-500/25 text-indigo-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Concept &amp; Formula
              </button>
              <button
                type="button"
                onClick={() => setTab('rust')}
                className={`rounded-md px-2.5 py-1 font-mono transition ${
                  tab === 'rust'
                    ? 'bg-indigo-500/25 text-indigo-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Rust Code
              </button>
            </div>

            {tab === 'rust' && (
              <div className="flex items-center gap-3">
                {rustSourcePath && (
                  <a
                    href={`${REPO_BLOB_BASE}${rustSourcePath}`}
                    target="_blank"
                    rel="noreferrer"
                    className="font-mono text-[11px] text-indigo-300 hover:text-indigo-200"
                  >
                    {rustSourcePath} ↗
                  </a>
                )}
                <button
                  type="button"
                  onClick={copyCode}
                  className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300 hover:border-slate-500 hover:text-white"
                >
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>
            )}
          </div>
        )}

        {tab === 'concept' || !rustCode ? (
          <div className="space-y-2 leading-relaxed text-slate-300">{children}</div>
        ) : (
          <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11.5px] leading-relaxed text-slate-200">
            <code>{rustCode}</code>
          </pre>
        )}
      </div>
    </details>
  );
}
