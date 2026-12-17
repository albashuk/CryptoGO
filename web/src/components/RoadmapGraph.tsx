import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
  PHASES,
  PROTOCOLS,
  PROTOCOL_BY_ID,
  getEffectiveStatus,
  getProgressStats,
  isProtocolOpenable,
  type ProtocolMeta,
  type ProtocolStatus,
} from '../protocols/registry';

interface Edge {
  from: string;
  to: string;
  conceptual: boolean;
}

interface MeasuredEdge extends Edge {
  path: string;
}

interface RoadmapGraphProps {
  onOpenProtocol?: (protocolId: string) => void;
}

function collectReachable(
  startId: string,
  adjacency: Map<string, string[]>,
): { direct: Set<string>; transitive: Set<string> } {
  const direct = new Set<string>(adjacency.get(startId) ?? []);
  const transitive = new Set<string>();
  const queue = [...direct];

  while (queue.length > 0) {
    const current = queue.shift()!;
    for (const next of adjacency.get(current) ?? []) {
      if (next !== startId && !direct.has(next) && !transitive.has(next)) {
        transitive.add(next);
        queue.push(next);
      }
    }
  }

  return { direct, transitive };
}

function statusBadge(status: ProtocolStatus) {
  switch (status) {
    case 'stable':
      return {
        label: 'Implemented',
        dotClass: 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]',
        cardClass:
          'border-emerald-400/70 bg-emerald-950/60 text-emerald-50 hover:border-emerald-300 hover:bg-emerald-900/60',
        badgeClass: 'border-emerald-400/40 bg-emerald-500/15 text-emerald-200',
      };
    case 'beta':
      return {
        label: 'Beta',
        dotClass: 'bg-amber-400',
        cardClass:
          'border-amber-400/70 bg-amber-950/50 text-amber-50 hover:border-amber-300 hover:bg-amber-900/50',
        badgeClass: 'border-amber-400/40 bg-amber-500/15 text-amber-200',
      };
    case 'wip':
      return {
        label: 'WIP',
        dotClass: 'bg-amber-400',
        cardClass:
          'border-dashed border-amber-400/70 bg-amber-950/40 text-amber-50 hover:border-amber-300',
        badgeClass: 'border-amber-400/40 bg-amber-500/15 text-amber-200',
      };
    case 'planned':
    default:
      return {
        label: 'Planned',
        dotClass: 'bg-slate-600',
        cardClass:
          'border-slate-800 bg-slate-900/80 text-slate-300 hover:border-slate-600 hover:bg-slate-900',
        badgeClass: 'border-slate-700 bg-slate-800/80 text-slate-400',
      };
  }
}

export function RoadmapGraph({ onOpenProtocol }: RoadmapGraphProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const nodeRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const [measuredEdges, setMeasuredEdges] = useState<MeasuredEdge[]>([]);
  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [pinnedId, setPinnedId] = useState<string | null>(null);

  const activeId = hoveredId ?? pinnedId;
  const activeProtocol = activeId ? PROTOCOL_BY_ID.get(activeId) ?? null : null;
  const stats = useMemo(() => getProgressStats(), []);

  const edges = useMemo<Edge[]>(() => {
    const list: Edge[] = [];
    for (const protocol of PROTOCOLS) {
      for (const dep of protocol.dependencies) {
        list.push({ from: dep, to: protocol.id, conceptual: false });
      }
      for (const dep of protocol.conceptualDeps ?? []) {
        list.push({ from: dep, to: protocol.id, conceptual: true });
      }
    }
    return list;
  }, []);

  const { upstreamMap, downstreamMap } = useMemo(() => {
    const up = new Map<string, string[]>();
    const down = new Map<string, string[]>();
    for (const protocol of PROTOCOLS) {
      up.set(protocol.id, []);
      down.set(protocol.id, []);
    }
    for (const edge of edges) {
      up.get(edge.to)?.push(edge.from);
      down.get(edge.from)?.push(edge.to);
    }
    return { upstreamMap: up, downstreamMap: down };
  }, [edges]);

  const highlight = useMemo(() => {
    if (!activeId) return null;
    const up = collectReachable(activeId, upstreamMap);
    const down = collectReachable(activeId, downstreamMap);
    const allUpstream = new Set([...up.direct, ...up.transitive]);
    const allDownstream = new Set([...down.direct, ...down.transitive]);
    return { activeId, up, down, allUpstream, allDownstream };
  }, [activeId, upstreamMap, downstreamMap]);

  const measureEdges = useCallback(() => {
    const container = containerRef.current;
    if (!container) return;
    const containerRect = container.getBoundingClientRect();

    const next: MeasuredEdge[] = [];
    for (const edge of edges) {
      const fromEl = nodeRefs.current.get(edge.from);
      const toEl = nodeRefs.current.get(edge.to);
      if (!fromEl || !toEl) continue;

      const a = fromEl.getBoundingClientRect();
      const b = toEl.getBoundingClientRect();

      const ax = a.left - containerRect.left;
      const ay = a.top - containerRect.top;
      const bx = b.left - containerRect.left;
      const by = b.top - containerRect.top;

      const sameRow = Math.abs(ay - by) < 24;
      let path: string;

      if (sameRow) {
        // Horizontal connection within the same row
        const leftToRight = ax < bx;
        const x1 = leftToRight ? ax + a.width : ax;
        const y1 = ay + a.height / 2;
        const x2 = leftToRight ? bx : bx + b.width;
        const y2 = by + b.height / 2;
        const dx = Math.max(18, Math.abs(x2 - x1) * 0.4);
        const cx1 = leftToRight ? x1 + dx : x1 - dx;
        const cx2 = leftToRight ? x2 - dx : x2 + dx;
        path = `M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`;
      } else {
        // Top-to-bottom curved dependency flow
        const x1 = ax + a.width / 2;
        const y1 = ay + a.height;
        const x2 = bx + b.width / 2;
        const y2 = by;
        const dy = Math.max(28, (y2 - y1) * 0.45);
        path = `M ${x1} ${y1} C ${x1} ${y1 + dy}, ${x2} ${y2 - dy}, ${x2} ${y2}`;
      }

      next.push({ ...edge, path });
    }
    setMeasuredEdges(next);
  }, [edges]);

  useLayoutEffect(() => {
    measureEdges();
  }, [measureEdges]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const observer = new ResizeObserver(() => measureEdges());
    observer.observe(container);
    window.addEventListener('resize', measureEdges);
    return () => {
      observer.disconnect();
      window.removeEventListener('resize', measureEdges);
    };
  }, [measureEdges]);

  const setNodeRef = (id: string) => (el: HTMLButtonElement | null) => {
    if (el) nodeRefs.current.set(id, el);
    else nodeRefs.current.delete(id);
  };

  const handleCardClick = (protocol: ProtocolMeta) => {
    if (isProtocolOpenable(protocol) && onOpenProtocol) {
      onOpenProtocol(protocol.id);
      return;
    }
    setPinnedId((prev) => (prev === protocol.id ? null : protocol.id));
  };

  const progressPct = Math.round((stats.implemented / stats.total) * 100);

  return (
    <section className="space-y-4">
      {/* Header & Progress Bar */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="space-y-1">
          <h3 className="text-lg font-semibold tracking-tight text-white">
            Protocol Dependency Roadmap
          </h3>
          <p className="text-xs text-slate-400">
            Built strictly bottom-up — hover or click any protocol to trace what it builds on and what depends on it.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs">
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1.5 text-emerald-200">
              <span className="h-2.5 w-2.5 rounded-full bg-emerald-400" />
              Implemented ({stats.implemented})
            </span>
            {stats.inProgress > 0 && (
              <span className="inline-flex items-center gap-1.5 text-amber-200">
                <span className="h-2.5 w-2.5 rounded-full bg-amber-400" />
                In Progress ({stats.inProgress})
              </span>
            )}
            <span className="inline-flex items-center gap-1.5 text-slate-400">
              <span className="h-2.5 w-2.5 rounded-full bg-slate-600" />
              Planned ({stats.planned})
            </span>
          </div>

          <div className="flex items-center gap-2">
            <div className="h-2 w-24 overflow-hidden rounded-full bg-slate-800">
              <div
                className="h-full rounded-full bg-emerald-400 transition-all duration-300"
                style={{ width: `${progressPct}%` }}
              />
            </div>
            <span className="font-mono text-slate-300">
              {stats.implemented}/{stats.total}
            </span>
          </div>
        </div>
      </div>

      {/* Live Inspector Strip */}
      <div className="min-h-[60px] rounded-xl border border-slate-800 bg-slate-900/75 px-4 py-3 text-xs">
        {activeProtocol ? (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-slate-400">{activeProtocol.code}</span>
                <span className="font-semibold text-white">{activeProtocol.name}</span>
                {activeProtocol.standard && (
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
                    {activeProtocol.standard}
                  </span>
                )}
                <span
                  className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${statusBadge(getEffectiveStatus(activeProtocol)).badgeClass}`}
                >
                  {statusBadge(getEffectiveStatus(activeProtocol)).label}
                </span>
              </div>
              <p className="text-slate-300">{activeProtocol.summary}</p>
            </div>

            <div className="flex flex-wrap items-center gap-3 text-[11px]">
              <span className="inline-flex items-center gap-1.5 text-sky-300">
                <span className="h-2 w-2 rounded-full bg-sky-400" />
                Requires: {highlight?.allUpstream.size ?? 0}
              </span>
              <span className="inline-flex items-center gap-1.5 text-violet-300">
                <span className="h-2 w-2 rounded-full bg-violet-400" />
                Used by: {highlight?.allDownstream.size ?? 0}
              </span>
              {pinnedId && (
                <button
                  type="button"
                  onClick={() => setPinnedId(null)}
                  className="rounded border border-slate-700 px-2 py-0.5 text-slate-300 hover:border-slate-500 hover:text-white"
                >
                  Clear selection
                </button>
              )}
            </div>
          </div>
        ) : (
          <div className="flex h-full flex-wrap items-center justify-between gap-2 py-1 text-slate-400">
            <span>
              Hover or click any protocol card to highlight its{' '}
              <span className="text-sky-300">upstream building blocks</span> and{' '}
              <span className="text-violet-300">downstream protocols</span>.
            </span>
            <span className="font-mono text-[11px] text-slate-500">
              Solid arrow = direct sub-block · Dashed = conceptual evolution
            </span>
          </div>
        )}
      </div>

      {/* Graph Canvas */}
      <div
        ref={containerRef}
        className="relative rounded-2xl border border-slate-800/90 bg-slate-950/70 p-4 sm:p-5"
      >
        {/* SVG Edges Layer */}
        <svg
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 h-full w-full overflow-visible"
        >
          <defs>
            <marker
              id="arrow-muted"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="5"
              markerHeight="5"
              orient="auto-start-reverse"
            >
              <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="rgba(100,116,139,0.55)" />
            </marker>
            <marker
              id="arrow-up"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="#38bdf8" />
            </marker>
            <marker
              id="arrow-down"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1.5 L 8 5 L 0 8.5 z" fill="#a78bfa" />
            </marker>
          </defs>

          {measuredEdges.map((edge) => {
            let stroke = 'rgba(71, 85, 105, 0.35)';
            let strokeWidth = 1.25;
            let marker = 'url(#arrow-muted)';
            let opacity = 1;

            if (highlight) {
              const isDirectUp = edge.to === highlight.activeId;
              const isDirectDown = edge.from === highlight.activeId;
              const isTransitiveUp =
                highlight.allUpstream.has(edge.from) && highlight.allUpstream.has(edge.to);
              const isTransitiveDown =
                highlight.allDownstream.has(edge.from) && highlight.allDownstream.has(edge.to);

              if (isDirectUp || isTransitiveUp) {
                stroke = '#38bdf8';
                strokeWidth = isDirectUp ? 2.25 : 1.6;
                marker = 'url(#arrow-up)';
                opacity = isDirectUp ? 0.95 : 0.65;
              } else if (isDirectDown || isTransitiveDown) {
                stroke = '#a78bfa';
                strokeWidth = isDirectDown ? 2.25 : 1.6;
                marker = 'url(#arrow-down)';
                opacity = isDirectDown ? 0.95 : 0.65;
              } else {
                opacity = 0.08;
              }
            }

            return (
              <path
                key={`${edge.from}->${edge.to}`}
                d={edge.path}
                fill="none"
                stroke={stroke}
                strokeWidth={strokeWidth}
                strokeDasharray={edge.conceptual ? '5 4' : undefined}
                markerEnd={marker}
                style={{ opacity, transition: 'opacity 160ms ease, stroke 160ms ease' }}
              />
            );
          })}
        </svg>

        {/* Phase Rows Layer */}
        <div className="relative z-10 space-y-6">
          {PHASES.map((phase) => {
            const phaseProtocols = PROTOCOLS.filter((p) => p.phase === phase.id);
            return (
              <div
                key={phase.id}
                className="rounded-xl border border-slate-800/70 bg-slate-900/35 p-3.5"
              >
                <div className="mb-3 flex items-center gap-2 text-xs">
                  <span className={`font-mono font-semibold ${phase.accent}`}>{phase.label}</span>
                  <span className="text-slate-600">/</span>
                  <span className="font-medium text-slate-300">{phase.title}</span>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                  {phaseProtocols.map((protocol) => {
                    const effectiveStatus = getEffectiveStatus(protocol);
                    const style = statusBadge(effectiveStatus);
                    const openable = isProtocolOpenable(protocol);

                    let relationRing = '';
                    let dimClass = '';
                    if (highlight) {
                      if (protocol.id === highlight.activeId) {
                        relationRing = 'ring-2 ring-white/80 shadow-lg';
                      } else if (highlight.allUpstream.has(protocol.id)) {
                        relationRing = 'ring-2 ring-sky-400/80 border-sky-400/70';
                      } else if (highlight.allDownstream.has(protocol.id)) {
                        relationRing = 'ring-2 ring-violet-400/80 border-violet-400/70';
                      } else {
                        dimClass = 'opacity-35';
                      }
                    }

                    return (
                      <button
                        key={protocol.id}
                        ref={setNodeRef(protocol.id)}
                        type="button"
                        onMouseEnter={() => setHoveredId(protocol.id)}
                        onMouseLeave={() => setHoveredId(null)}
                        onFocus={() => setHoveredId(protocol.id)}
                        onBlur={() => setHoveredId(null)}
                        onClick={() => handleCardClick(protocol)}
                        className={`group flex flex-col items-start gap-1 rounded-xl border px-3.5 py-2.5 text-left transition-all duration-150 ${style.cardClass} ${relationRing} ${dimClass} ${openable ? 'cursor-pointer' : 'cursor-default'}`}
                      >
                        <div className="flex w-full items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-2 font-mono text-[11px] text-slate-400">
                            <span className={`h-2 w-2 rounded-full ${style.dotClass}`} />
                            {protocol.code}
                          </span>
                          {effectiveStatus !== 'planned' && (
                            <span
                              className={`rounded-full border px-1.5 py-0.5 text-[10px] font-medium ${style.badgeClass}`}
                            >
                              {style.label}
                            </span>
                          )}
                        </div>
                        <div className="text-sm font-semibold leading-snug">{protocol.name}</div>
                        {protocol.standard && (
                          <div className="font-mono text-[11px] text-slate-400">
                            {protocol.standard}
                          </div>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </section>
  );
}
