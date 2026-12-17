import { useEffect, useState } from 'react';
import { APP_ENV, IS_LOCAL, IS_STAGING } from './config/env';
import { computeXorPreview, getEngineVersion, type XorPreview } from './lib/wasm';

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

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      {IS_STAGING && (
        <div className="bg-amber-500/15 border-b border-amber-500/30 px-4 py-2 text-center text-xs font-medium text-amber-200">
          Staging Preview (<code className="font-mono">dev</code> branch) — work-in-progress protocols enabled
        </div>
      )}

      <header className="border-b border-slate-800/80 bg-slate-900/50 backdrop-blur">
        <div className="mx-auto flex max-w-4xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-500/20 text-sm font-bold text-indigo-300 ring-1 ring-indigo-400/30">
              CG
            </span>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-white">CryptoGO</h1>
              <p className="text-xs text-slate-400">Interactive Cryptography Playground</p>
            </div>
          </div>

          <div className="flex items-center gap-2 text-xs">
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

      <main className="mx-auto flex w-full max-w-4xl flex-1 flex-col gap-8 px-6 py-12">
        <section className="space-y-3">
          <h2 className="text-3xl font-bold tracking-tight text-white">
            Hello, Cryptography.
          </h2>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-300">
            CryptoGO is a browser-native visual playground powered by Rust and WebAssembly.
            Explore cryptographic primitives step by step — from hashing and symmetric ciphers
            to post-quantum NIST standards (<code className="font-mono text-indigo-300">SLH-DSA</code>,{' '}
            <code className="font-mono text-indigo-300">ML-KEM</code>,{' '}
            <code className="font-mono text-indigo-300">ML-DSA</code>).
          </p>
        </section>

        <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 shadow-xl">
          <div className="mb-5 flex items-center justify-between">
            <div>
              <h3 className="text-sm font-semibold uppercase tracking-wider text-indigo-300">
                WASM Pipeline Smoke Test
              </h3>
              <p className="text-xs text-slate-400">
                Live repeating-key XOR executed inside the compiled Rust WebAssembly core.
              </p>
            </div>
            <span className="rounded-md bg-slate-800 px-2 py-1 font-mono text-xs text-slate-300">
              M ⊕ K
            </span>
          </div>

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
                  <span className="text-xs font-medium text-slate-300">Key (UTF-8)</span>
                  <input
                    type="text"
                    value={key}
                    onChange={(e) => setKey(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm text-white outline-none focus:border-indigo-400"
                    placeholder="Type a key..."
                  />
                </label>
              </div>

              <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-950/90 p-4 font-mono text-xs">
                <div>
                  <div className="text-slate-500">Input ({preview?.input_len ?? 0} bytes)</div>
                  <div className="mt-1 break-all text-slate-300">{preview?.input_hex || '—'}</div>
                </div>
                <div>
                  <div className="text-slate-500">Key</div>
                  <div className="mt-1 break-all text-sky-300">{preview?.key_hex || '—'}</div>
                </div>
                <div className="border-t border-slate-800 pt-2">
                  <div className="text-slate-500">Output (Input ⊕ Key)</div>
                  <div className="mt-1 break-all text-emerald-300">{preview?.output_hex || '—'}</div>
                </div>
              </div>
            </div>
          )}
        </section>

        <section className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800/80 bg-slate-900/40 px-5 py-4 text-xs text-slate-400">
          <div>
            Next up on the roadmap:{' '}
            <span className="font-mono text-slate-200">1.1 SHA-256</span> →{' '}
            <span className="font-mono text-slate-200">1.2 HMAC &amp; HKDF</span>
          </div>
          <a
            href="https://github.com/albashuk/CryptoGO"
            target="_blank"
            rel="noreferrer"
            className="font-medium text-indigo-300 hover:text-indigo-200"
          >
            View repository &amp; roadmap →
          </a>
        </section>
      </main>
    </div>
  );
}
