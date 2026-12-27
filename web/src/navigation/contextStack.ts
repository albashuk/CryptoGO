import { useCallback, useEffect, useState } from 'react';
import { PROTOCOL_BY_ID, isProtocolOpenable } from '../protocols/registry';

export interface StackFrame {
  protocolId: string;
  /** Optional contextual title when drilled down from a parent protocol (e.g., "Inner SHA-256"). */
  contextLabel?: string;
  /** Protocol-specific state parameters (e.g., `{ mode: 'utf8', msg: 'abc', round: '14' }`). */
  params: Record<string, string>;
  /** Parent scroll position preserved before drilling down into a child block. */
  savedScrollY?: number;
}

export interface DrillDownTarget {
  protocolId: string;
  contextLabel?: string;
  params?: Record<string, string>;
}

interface DocumentWithViewTransition {
  startViewTransition?: (callback: () => void) => void;
}

function runWithTransition(fn: () => void) {
  const doc = document as unknown as DocumentWithViewTransition;
  if (typeof doc.startViewTransition === 'function') {
    doc.startViewTransition(fn);
  } else {
    fn();
  }
}

function parseLocationHash(hash: string): StackFrame[] {
  const raw = hash.startsWith('#') ? hash.slice(1) : hash;
  const trimmed = raw.startsWith('/') ? raw.slice(1) : raw;
  if (!trimmed) return [];

  const [pathPart, queryPart = ''] = trimmed.split('?');
  const protocolId = decodeURIComponent(pathPart.trim());
  const meta = PROTOCOL_BY_ID.get(protocolId);
  if (!meta || !isProtocolOpenable(meta)) {
    return [];
  }

  const params: Record<string, string> = {};
  const search = new URLSearchParams(queryPart);
  search.forEach((value, key) => {
    params[key] = value;
  });

  return [{ protocolId, params }];
}

function serializeFrameToHash(frame: StackFrame | null): string {
  if (!frame) return '';
  const search = new URLSearchParams();
  for (const [k, v] of Object.entries(frame.params)) {
    if (v !== '') {
      search.set(k, v);
    }
  }
  const qs = search.toString();
  return qs ? `#/${encodeURIComponent(frame.protocolId)}?${qs}` : `#/${encodeURIComponent(frame.protocolId)}`;
}

export function useContextStack() {
  const [stack, setStack] = useState<StackFrame[]>(() =>
    typeof window !== 'undefined' ? parseLocationHash(window.location.hash) : [],
  );

  const currentFrame = stack.length > 0 ? stack[stack.length - 1] : null;

  // Sync browser Back/Forward hash navigation with the context stack
  useEffect(() => {
    const onHashChange = () => {
      const currentHash = window.location.hash;
      const parsed = parseLocationHash(currentHash);
      setStack((prev) => {
        const top = prev.length > 0 ? prev[prev.length - 1] : null;
        if (top && serializeFrameToHash(top) === currentHash) {
          return prev;
        }
        if (prev.length > 1) {
          const parentIdx = prev.findIndex((frame) => serializeFrameToHash(frame) === currentHash);
          if (parentIdx >= 0) {
            const target = prev[parentIdx];
            if (target.savedScrollY !== undefined) {
              const restoreY = target.savedScrollY;
              requestAnimationFrame(() => {
                window.scrollTo({ top: restoreY, behavior: 'instant' as ScrollBehavior });
              });
            }
            return prev.slice(0, parentIdx + 1);
          }
        }
        return parsed;
      });
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const syncUrlHash = useCallback((frame: StackFrame | null, pushHistory: boolean) => {
    if (typeof window === 'undefined') return;
    const nextHash = serializeFrameToHash(frame);
    const url = nextHash
      ? `${window.location.pathname}${window.location.search}${nextHash}`
      : `${window.location.pathname}${window.location.search}`;
    if (pushHistory) {
      window.history.pushState(null, '', url);
    } else {
      window.history.replaceState(null, '', url);
    }
  }, []);

  const openProtocol = useCallback(
    (protocolId: string, params: Record<string, string> = {}) => {
      const meta = PROTOCOL_BY_ID.get(protocolId);
      if (!meta || !isProtocolOpenable(meta)) return;
      const frame: StackFrame = { protocolId, params };
      runWithTransition(() => {
        setStack([frame]);
        syncUrlHash(frame, true);
        window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
      });
    },
    [syncUrlHash],
  );

  const drillDown = useCallback(
    (target: DrillDownTarget) => {
      const meta = PROTOCOL_BY_ID.get(target.protocolId);
      if (!meta || !isProtocolOpenable(meta)) return;
      const scrollY = typeof window !== 'undefined' ? window.scrollY : 0;
      const childFrame: StackFrame = {
        protocolId: target.protocolId,
        contextLabel: target.contextLabel,
        params: target.params ?? {},
      };
      runWithTransition(() => {
        setStack((prev) => {
          if (prev.length === 0) return [childFrame];
          const updatedParent = { ...prev[prev.length - 1], savedScrollY: scrollY };
          return [...prev.slice(0, -1), updatedParent, childFrame];
        });
        syncUrlHash(childFrame, true);
        window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
      });
    },
    [syncUrlHash],
  );

  const popToIndex = useCallback(
    (index: number) => {
      runWithTransition(() => {
        setStack((prev) => {
          if (index < 0) {
            syncUrlHash(null, true);
            window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
            return [];
          }
          const nextStack = prev.slice(0, index + 1);
          const targetFrame = nextStack[nextStack.length - 1] ?? null;
          syncUrlHash(targetFrame, true);
          if (targetFrame?.savedScrollY !== undefined) {
            const restoreY = targetFrame.savedScrollY;
            requestAnimationFrame(() => {
              window.scrollTo({ top: restoreY, behavior: 'instant' as ScrollBehavior });
            });
          }
          return nextStack;
        });
      });
    },
    [syncUrlHash],
  );

  const goBack = useCallback(() => {
    popToIndex(stack.length - 2);
  }, [popToIndex, stack.length]);

  const goHome = useCallback(() => {
    popToIndex(-1);
  }, [popToIndex]);

  const updateCurrentParams = useCallback(
    (patch: Record<string, string | null>) => {
      setStack((prev) => {
        if (prev.length === 0) return prev;
        const current = prev[prev.length - 1];
        const nextParams = { ...current.params };
        let changed = false;

        for (const [k, v] of Object.entries(patch)) {
          if (v === null || v === '') {
            if (k in nextParams) {
              delete nextParams[k];
              changed = true;
            }
          } else if (nextParams[k] !== v) {
            nextParams[k] = v;
            changed = true;
          }
        }

        if (!changed) return prev;
        const updatedFrame: StackFrame = { ...current, params: nextParams };
        syncUrlHash(updatedFrame, false);
        return [...prev.slice(0, -1), updatedFrame];
      });
    },
    [syncUrlHash],
  );

  return {
    stack,
    currentFrame,
    openProtocol,
    drillDown,
    popToIndex,
    goBack,
    goHome,
    updateCurrentParams,
  };
}
