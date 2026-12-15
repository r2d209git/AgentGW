/**
 * Console-wide auto refresh: one interval (persisted per browser) that re-fetches every
 * on-screen query except the ones an editor is working on.
 */
import type { Query } from '@tanstack/react-query';

export const REFRESH_OPTIONS = [
  { ms: 0, label: '끔' },
  { ms: 5_000, label: '5초' },
  { ms: 10_000, label: '10초' },
  { ms: 30_000, label: '30초' },
  { ms: 60_000, label: '1분' },
] as const;

export const DEFAULT_REFRESH_MS = 10_000;
const KEY = 'agentgw-admin-auto-refresh';
const EVENT = 'agentgw-auto-refresh-change';

/** Config being edited (and the immutable schema / history snapshots) must never be swapped
 * under the editor by a background refresh; everything else is observability data. */
const NEVER_AUTO = new Set(['config', 'config-schema']);

export function isAutoRefreshable(query: Pick<Query, 'queryKey'>): boolean {
  const [head, sub] = query.queryKey as readonly unknown[];
  if (typeof head !== 'string' || NEVER_AUTO.has(head)) return false;
  return !(head === 'config-history' && sub !== undefined); // a single past version never changes
}

function isAllowed(ms: number): boolean {
  return REFRESH_OPTIONS.some((o) => o.ms === ms);
}

export function readRefreshMs(): number {
  try {
    const raw = localStorage.getItem(KEY);
    const ms = raw === null ? DEFAULT_REFRESH_MS : Number(raw);
    return isAllowed(ms) ? ms : DEFAULT_REFRESH_MS;
  } catch {
    return DEFAULT_REFRESH_MS;
  }
}

export function writeRefreshMs(ms: number): void {
  if (!isAllowed(ms)) return;
  try {
    localStorage.setItem(KEY, String(ms));
  } catch {
    /* storage unavailable: the choice then lasts for this page only */
  }
  window.dispatchEvent(new Event(EVENT));
}

export function subscribeRefreshMs(cb: () => void): () => void {
  window.addEventListener(EVENT, cb);
  window.addEventListener('storage', cb); // other tabs
  return () => {
    window.removeEventListener(EVENT, cb);
    window.removeEventListener('storage', cb);
  };
}
