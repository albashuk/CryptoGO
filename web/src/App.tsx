import { useEffect, useMemo, useState } from 'react';
import { RoadmapGraph } from './components/RoadmapGraph';
import { APP_ENV, IS_LOCAL, IS_STAGING } from './config/env';
import { computeXorPreview, getEngineVersion, type XorPreview } from './lib/wasm';

const REPO_URL = 'https://github.com/albashuk/CryptoGO';
const ROADMAP_URL = 'https://github.com/albashuk/CryptoGO/blob/main/ROADMAP.md';

function formatHexPairs(hex: string): string {
  return hex.match(/.{1,2}/g)?.join(' ') ?? '';
}

function expandKeyHex(keyHex: string, targetBytes: number): string {
  if (!keyHex || targetBytes === 0) return '';
  const keyBytes = keyHex.match(/.{1,2}/g) ?? [];
  if (keyBytes.length === 0) return '';
  return Array.from({ length: targetBytes }, (_, i) => keyBytes[i % keyBytes.length]).join(' ');
}

export function App() {
  const [engineVersion, setEngineVersion] = useState<string | null>(null);
  const [wasmError, setWasmError] = useState<string | null>(null);
  const [message, setMessage] = useState('Hello, CryptoGO!');
  const [key, setKey] = useState('key');
  const [preview, setPreview] = useState<XorPreview | null>(null);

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

  useEffect(() => {
    let active = true;
    computeXorPreview(message, key)
      .then((res) => {
        if (active) setPreview(res);
      })
      .catch((err: unknown) => {
        if (active) setWasmError(err instanceof Error ? err.message : String(err));
      });
    return () => {
      active = false;
    };
  }, [message, key]);

  const alignedInput = useMemo(() => formatHexPairs(preview?.input_hex ?? ''), [preview]);
  const alignedKey = useMemo(
    () => expandKeyHex(preview?.key_hex ?? '', preview?.input_len ?? 0),
    [preview],
  );
  const alignedOutput = useMemo(() => formatHexPairs(preview?.output_hex ?? ''), [preview]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {IS_STAGING && (
        <div className="bg-amber-500/15 border-b border-amber-500/30 px-4 py-2 text-center text-xs font-medium text-amber-200">
          Staging Preview (<code className="font-mono">dev</code> branch) — work-in-progress protocols enabled
        </div>
      )}

      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-900/75 backdrop-blur">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-6 py-3.5">
          <div className="flex items-center gap-3">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-500/20 text-sm font-bold text-indigo-300 ring-1 ring-indigo-400/30">
              CG
            </span>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-white">CryptoGO</h1>
              <p className="text-xs text-slate-400">Interactive Cryptography Playground</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 text-xs">
            <a
              href={ROADMAP_URL}
              target="_blank"
              rel="noreferrer"
              className="rounded-lg border border-slate-700/90 bg-slate-800/70 px-3 py-1.5 font-medium text-slate-200 transition hover:border-indigo-400/60 hover:text-white"
            >
              Roadmap (MD)
            </a>
            <a
              href={REPO_URL}
              target="_blank"
              rel="noreferrer"
              className="rounded-lg border border-slate-700/90 bg-slate-800/70 px-3 py-1.5 font-medium text-slate-200 transition hover:border-indigo-400/60 hover:text-white"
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
      </header>

      <main className="mx-auto flex w-full max-w-6xl flex-1 flex-col gap-10 px-6 py-10">
        <section className="space-y-3">
          <h2 className="text-3xl font-bold tracking-tight text-white">
            Explore Modern Cryptography, Block by Block.
          </h2>
          <p className="max-w-3xl text-sm leading-relaxed text-slate-300">
            CryptoGO runs deterministic Rust implementations compiled to WebAssembly directly in your browser.
            Inspect internal rounds, trace 1-bit avalanche changes, and drill down from high-level post-quantum
            standards (<code className="font-mono text-indigo-300">SLH-DSA</code>,{' '}
            <code className="font-mono text-indigo-300">ML-KEM</code>,{' '}
            <code className="font-mono text-indigo-300">ML-DSA</code>) into their underlying primitives.
          </p>
        </section>

        <RoadmapGraph />

        <details className="group rounded-2xl border border-slate-800 bg-slate-900/60">
          <summary className="flex cursor-pointer list-none items-center justify-between px-6 py-4">
            <div>
              <h3 className="text-sm font-semibold uppercase tracking-wider text-indigo-300">
                WASM Engine Smoke Test (Repeating-Key XOR)
              </h3>
              <p className="text-xs text-slate-400">
                Quick check confirming live browser ↔ Rust WebAssembly execution with byte-aligned keystream.
              </p>
            </div>
            <span className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 font-mono text-xs text-slate-300 group-open:border-indigo-400/50 group-open:text-indigo-200">
              Toggle M ⊕ K
            </span>
          </summary>

          <div className="border-t border-slate-800/80 p-6">
            {wasmError ? (
              <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 font-mono text-xs text-rose-200">
                Failed to initialize WebAssembly module: {wasmError}
              </div>
            ) : (
              <div className="grid gap-5 md:grid-cols-2">
                <div className="space-y-4">
                  <label className="block space-y-1.5">
                    <span className="text-xs font-medium text-slate-300">Message (UTF-8)</span>
                    <input
                      type="text"
                      value={message}
                      onChange={(e) => setMessage(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white outline-none focus:border-indigo-400"
                      placeholder="Type any message..."
                    />
                  </label>

                  <label className="block space-y-1.5">
                    <span className="text-xs font-medium text-slate-300">
                      Repeating Key (UTF-8, cycles every {(preview?.key_hex.length ?? 0) / 2} bytes)
                    </span>
                    <input
                      type="text"
                      value={key}
                      onChange={(e) => setKey(e.target.value)}
                      className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white outline-none focus:border-indigo-400"
                      placeholder="Type a key..."
                    />
                  </label>
                </div>

                <div className="space-y-3 overflow-x-auto rounded-xl border border-slate-800 bg-slate-950/90 p-4 font-mono text-xs">
                  <div>
                    <div className="text-slate-500">Input ({preview?.input_len ?? 0} bytes)</div>
                    <div className="mt-1 whitespace-pre text-slate-300">{alignedInput || '—'}</div>
                  </div>
                  <div>
                    <div className="text-slate-500">
                      Keystream (repeated <span className="text-sky-400">{formatHexPairs(preview?.key_hex ?? '') || '∅'}</span>)
                    </div>
                    <div className="mt-1 whitespace-pre text-sky-300">{alignedKey || '—'}</div>
                  </div>
                  <div className="border-t border-slate-800 pt-2">
                    <div className="text-slate-500">Output (Input ⊕ Keystream)</div>
                    <div className="mt-1 whitespace-pre text-emerald-300">{alignedOutput || '—'}</div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </details>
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
