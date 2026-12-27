import { useEffect, useMemo, useState } from 'react';
import { RoadmapGraph } from './components/RoadmapGraph';
import { APP_ENV, IS_LOCAL, IS_STAGING } from './config/env';
import { getEngineVersion } from './lib/wasm';
import { useContextStack } from './navigation/contextStack';
import {
  PROTOCOLS,
  PROTOCOL_BY_ID,
  getEffectiveStatus,
  isProtocolOpenable,
} from './protocols/registry';
import { HmacHkdfView } from './protocols/hmac/HmacHkdfView';
import { Sha256View } from './protocols/sha256/Sha256View';

const REPO_URL = 'https://github.com/albashuk/CryptoGO';
const ROADMAP_URL = 'https://github.com/albashuk/CryptoGO/blob/main/ROADMAP.md';

export function App() {
  const [engineVersion, setEngineVersion] = useState<string | null>(null);
  const [wasmError, setWasmError] = useState<string | null>(null);
  const [copiedLink, setCopiedLink] = useState(false);

  const {
    stack,
    currentFrame,
    openProtocol,
    drillDown,
    popToIndex,
    goBack,
    goHome,
    updateCurrentParams,
  } = useContextStack();

  const openableProtocols = useMemo(
    () => PROTOCOLS.filter((protocol) => isProtocolOpenable(protocol)),
    [],
  );

  useEffect(() => {
    let active = true;
    getEngineVersion()
      .then((ver) => {
        if (active) setEngineVersion(ver);
      })
      .catch((err: unknown) => {
        if (active) setWasmError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, []);

  const copyShareUrl = async () => {
    await navigator.clipboard.writeText(window.location.href);
    setCopiedLink(true);
    setTimeout(() => setCopiedLink(false), 1600);
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {IS_STAGING && (
        <div className="bg-amber-500/15 border-b border-amber-500/30 px-4 py-2 text-center text-xs font-medium text-amber-200">
          Staging Preview (<code className="font-mono">dev</code> branch) — work-in-progress protocols enabled
        </div>
      )}

      <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-slate-900/80 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-6 py-3">
          <div className="flex flex-wrap items-center gap-4">
            <button
              type="button"
              onClick={goHome}
              className="flex items-center gap-2.5 text-left transition hover:opacity-90"
            >
              <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-500/20 text-sm font-bold text-indigo-300 ring-1 ring-indigo-400/30">
                CG
              </span>
              <div>
                <h1 className="text-base font-semibold tracking-tight text-white">CryptoGO</h1>
                <p className="text-[11px] text-slate-400">Interactive Cryptography Playground</p>
              </div>
            </button>

            {/* Top-Level Protocol Tabs */}
            <nav className="flex flex-wrap items-center gap-1.5 pl-2 text-xs">
              <button
                type="button"
                onClick={goHome}
                className={`rounded-lg px-3 py-1.5 font-medium transition ${
                  currentFrame === null
                    ? 'bg-indigo-500/20 text-indigo-100 ring-1 ring-indigo-400/40'
                    : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                Roadmap Map
              </button>

              {openableProtocols.map((protocol) => {
                const isActive =
                  stack.length === 1 && currentFrame?.protocolId === protocol.id;
                const effective = getEffectiveStatus(protocol);
                return (
                  <button
                    key={protocol.id}
                    type="button"
                    onClick={() => openProtocol(protocol.id)}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-medium transition ${
                      isActive
                        ? 'bg-emerald-500/20 text-emerald-100 ring-1 ring-emerald-400/50'
                        : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                    }`}
                  >
                    <span className="font-mono text-[11px] text-slate-400">{protocol.code}</span>
                    <span>{protocol.name}</span>
                    {effective !== 'stable' && (
                      <span className="rounded bg-amber-500/20 px-1 py-0.2 font-mono text-[10px] uppercase text-amber-200">
                        {effective}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <a
              href={ROADMAP_URL}
              target="_blank"
              rel="noreferrer"
              className="rounded-lg border border-slate-700/90 bg-slate-800/70 px-2.5 py-1.5 font-medium text-slate-200 transition hover:border-indigo-400/60 hover:text-white"
            >
              Roadmap (MD)
            </a>
            <a
              href={REPO_URL}
              target="_blank"
              rel="noreferrer"
              className="rounded-lg border border-slate-700/90 bg-slate-800/70 px-2.5 py-1.5 font-medium text-slate-200 transition hover:border-indigo-400/60 hover:text-white"
            >
              GitHub
            </a>
            {(IS_LOCAL || IS_STAGING) && (
              <span className="rounded-full border border-slate-700 bg-slate-800 px-2.5 py-1 font-mono text-slate-300">
                env: {APP_ENV}
              </span>
            )}
            {wasmError ? (
              <span className="rounded-full border border-rose-500/40 bg-rose-500/10 px-2.5 py-1 font-mono text-rose-300">
                WASM error
              </span>
            ) : engineVersion ? (
              <span className="rounded-full border border-emerald-500/40 bg-emerald-500/10 px-2.5 py-1 font-mono text-emerald-300">
                Rust WASM v{engineVersion}
              </span>
            ) : (
              <span className="rounded-full border border-slate-700 bg-slate-800 px-2.5 py-1 font-mono text-slate-400">
                Loading WASM...
              </span>
            )}
          </div>
        </div>

        {/* Context Stack Breadcrumb Bar when viewing a protocol */}
        {currentFrame && (
          <div className="border-t border-slate-800/80 bg-slate-950/75">
            <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 px-6 py-2 text-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={goHome}
                  className="text-slate-400 transition hover:text-white"
                >
                  Roadmap
                </button>
                {stack.map((frame, idx) => {
                  const meta = PROTOCOL_BY_ID.get(frame.protocolId);
                  const isTop = idx === stack.length - 1;
                  return (
                    <span key={`${frame.protocolId}-${idx}`} className="inline-flex items-center gap-1.5">
                      <span className="text-slate-600">/</span>
                      {isTop ? (
                        <span className="font-medium text-emerald-300">
                          {meta ? `${meta.code} ${meta.name}` : frame.protocolId}
                          {frame.contextLabel && (
                            <span className="ml-1.5 rounded bg-indigo-500/20 px-1.5 py-0.5 font-mono text-[11px] text-indigo-200">
                              {frame.contextLabel}
                            </span>
                          )}
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => popToIndex(idx)}
                          className="inline-flex items-center gap-1.5 text-indigo-300 transition hover:text-white"
                        >
                          <span>{meta ? `${meta.code} ${meta.name}` : frame.protocolId}</span>
                          {frame.contextLabel && (
                            <span className="rounded bg-indigo-500/15 px-1.5 py-0.5 font-mono text-[10px] text-indigo-200/90">
                              {frame.contextLabel}
                            </span>
                          )}
                        </button>
                      )}
                    </span>
                  );
                })}
              </div>

              <div className="flex items-center gap-2">
                {stack.length > 1 && (
                  <button
                    type="button"
                    onClick={goBack}
                    className="rounded-lg border border-indigo-400/50 bg-indigo-500/20 px-2.5 py-1 font-medium text-indigo-100 hover:bg-indigo-500/30"
                  >
                    ← Return to parent block
                  </button>
                )}
                <button
                  type="button"
                  onClick={copyShareUrl}
                  title="Copy direct URL to this exact input, round, and bit-flip state"
                  className="rounded-lg border border-slate-700 bg-slate-800/90 px-2.5 py-1 font-mono text-[11px] text-slate-200 transition hover:border-indigo-400/60 hover:text-white"
                >
                  {copiedLink ? 'Link Copied!' : 'Share State Link'}
                </button>
              </div>
            </div>
          </div>
        )}
      </header>

      <main className="mx-auto flex w-full max-w-6xl flex-1 flex-col gap-10 px-6 py-8">
        {wasmError && (
          <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 font-mono text-xs text-rose-200">
            Failed to initialize WebAssembly module: {wasmError}
          </div>
        )}

        {currentFrame === null ? (
          <>
            <section className="space-y-3">
              <h2 className="text-3xl font-bold tracking-tight text-white">
                Explore Modern Cryptography, Block by Block.
              </h2>
              <p className="max-w-3xl text-sm leading-relaxed text-slate-300">
                CryptoGO runs deterministic Rust implementations compiled to WebAssembly directly in
                your browser. Click any <span className="font-medium text-emerald-300">emerald</span>{' '}
                protocol card below to launch its interactive playground, flip individual bits, and
                trace internal state transitions.
              </p>
            </section>

            <RoadmapGraph onOpenProtocol={(id) => openProtocol(id)} />
          </>
        ) : currentFrame.protocolId === 'sha256' ? (
          <Sha256View
            key={`sha256-${stack.length}`}
            params={currentFrame.params}
            onUpdateParams={updateCurrentParams}
          />
        ) : currentFrame.protocolId === 'hmac' ? (
          <HmacHkdfView
            key={`hmac-${stack.length}`}
            params={currentFrame.params}
            contextLabel={currentFrame.contextLabel}
            onUpdateParams={updateCurrentParams}
            onDrillDown={drillDown}
          />
        ) : null}
      </main>

      <footer className="border-t border-slate-800/70 bg-slate-950 py-5 text-xs text-slate-500">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-6">
          <span>CryptoGO · MIT License</span>
          <div className="flex items-center gap-4">
            <a
              href={ROADMAP_URL}
              target="_blank"
              rel="noreferrer"
              className="text-slate-400 hover:text-indigo-300"
            >
              ROADMAP.md
            </a>
            <a
              href={REPO_URL}
              target="_blank"
              rel="noreferrer"
              className="text-slate-400 hover:text-indigo-300"
            >
              GitHub Repository
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}
