import { useState } from 'react';
import type { DrillDownTarget } from '../../navigation/contextStack';
import { PROTOCOL_BY_ID } from '../registry';
import { HkdfPanel } from './HkdfPanel';
import { HmacPanel } from './HmacPanel';

interface HmacHkdfViewProps {
  params: Record<string, string>;
  contextLabel?: string;
  onUpdateParams: (patch: Record<string, string | null>) => void;
  onDrillDown: (target: DrillDownTarget) => void;
}

type ActiveTab = 'hmac' | 'hkdf';

export function HmacHkdfView({
  params,
  contextLabel,
  onUpdateParams,
  onDrillDown,
}: HmacHkdfViewProps) {
  const protocolMeta = PROTOCOL_BY_ID.get('hmac');
  const [activeTab, setActiveTab] = useState<ActiveTab>(() =>
    params.tab === 'hkdf' ? 'hkdf' : 'hmac',
  );

  const switchTab = (next: ActiveTab) => {
    if (next === activeTab) return;
    setActiveTab(next);
    if (next === 'hmac') {
      onUpdateParams({
        tab: 'hmac',
        ikmMode: null,
        ikm: null,
        ikmHex: null,
        saltMode: null,
        salt: null,
        saltHex: null,
        infoMode: null,
        info: null,
        infoHex: null,
        len: null,
        tblock: null,
        flipTarget: null,
        flips: null,
        diffHex: null,
        flip: null,
      });
    } else {
      onUpdateParams({
        tab: 'hkdf',
        keyMode: null,
        key: null,
        keyHex: null,
        msgMode: null,
        msg: null,
        msgHex: null,
        flipTarget: null,
        flips: null,
        diffHex: null,
        flip: null,
      });
    }
  };

  return (
    <div className="space-y-6">
      {/* Protocol Title & Verified References Header */}
      <section className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="rounded bg-indigo-500/20 px-2 py-0.5 font-mono text-xs font-semibold text-indigo-300">
            1.2
          </span>
          <h2 className="text-2xl font-bold tracking-tight text-white">HMAC &amp; HKDF</h2>
          {contextLabel && (
            <span className="rounded-md border border-indigo-400/50 bg-indigo-500/20 px-2 py-0.5 font-mono text-xs text-indigo-100">
              {contextLabel}
            </span>
          )}
          {protocolMeta?.references?.map((ref) => (
            <a
              key={ref.url}
              href={ref.url}
              target="_blank"
              rel="noreferrer"
              className={`rounded-md border px-2 py-0.5 font-mono text-[11px] transition ${
                ref.kind === 'spec'
                  ? 'border-indigo-500/40 bg-indigo-500/10 text-indigo-200 hover:border-indigo-400 hover:text-white'
                  : 'border-slate-700 bg-slate-800/80 text-slate-300 hover:border-slate-500 hover:text-white'
              }`}
            >
              {ref.label} ↗
            </a>
          ))}
        </div>

        <p className="max-w-3xl text-sm leading-relaxed text-slate-300">
          Keyed message authentication (<code className="font-mono text-sky-300">HMAC-SHA256</code>)
          preventing Merkle–Damgård length-extension attacks, and extract-and-expand key derivation (
          <code className="font-mono text-emerald-300">HKDF-SHA256</code>) built directly on top of
          HMAC. Click any embedded sub-block to drill down with live intermediate bytes.
        </p>

        {/* Sub-Protocol Mode Tabs */}
        <div className="pt-1">
          <div className="inline-flex flex-wrap rounded-xl border border-slate-800 bg-slate-900/90 p-1">
            <button
              type="button"
              onClick={() => switchTab('hmac')}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold transition ${
                activeTab === 'hmac'
                  ? 'bg-indigo-500/25 text-white ring-1 ring-indigo-400/50'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <span>HMAC-SHA256</span>
              <span className="rounded bg-slate-950/70 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                RFC 2104
              </span>
            </button>
            <button
              type="button"
              onClick={() => switchTab('hkdf')}
              className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-xs font-semibold transition ${
                activeTab === 'hkdf'
                  ? 'bg-emerald-500/25 text-white ring-1 ring-emerald-400/50'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              <span>HKDF-SHA256</span>
              <span className="rounded bg-slate-950/70 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                RFC 5869
              </span>
            </button>
          </div>
        </div>
      </section>

      {activeTab === 'hmac' ? (
        <HmacPanel
          params={params}
          onUpdateParams={onUpdateParams}
          onDrillDown={onDrillDown}
        />
      ) : (
        <HkdfPanel
          params={params}
          onUpdateParams={onUpdateParams}
          onDrillDown={onDrillDown}
        />
      )}
    </div>
  );
}
