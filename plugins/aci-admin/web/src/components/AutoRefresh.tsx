import { useQueryClient } from '@tanstack/react-query';
import { useCallback, useEffect, useState, useSyncExternalStore } from 'react';
import {
  DEFAULT_REFRESH_MS,
  isAutoRefreshable,
  readRefreshMs,
  REFRESH_OPTIONS,
  subscribeRefreshMs,
  writeRefreshMs,
} from '../lib/autoRefresh';

const pad = (n: number) => String(n).padStart(2, '0');
const fmtTime = (t: number) => {
  const d = new Date(t);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
};

/**
 * Topbar control: re-fetch the data on screen every N seconds (or now). Skips hidden tabs and
 * catches up as soon as the tab is visible again. The config editor is never refreshed under you.
 */
export function AutoRefresh() {
  const qc = useQueryClient();
  const ms = useSyncExternalStore(subscribeRefreshMs, readRefreshMs, () => DEFAULT_REFRESH_MS);
  const [last, setLast] = useState(() => Date.now());
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    setBusy(true);
    try {
      await qc.invalidateQueries({ predicate: isAutoRefreshable, refetchType: 'active' });
    } finally {
      setBusy(false);
      setLast(Date.now());
    }
  }, [qc]);

  useEffect(() => {
    if (ms === 0) return undefined;
    const tick = () => {
      if (!document.hidden) void refresh();
    };
    const id = window.setInterval(tick, ms);
    const onVisible = () => {
      if (!document.hidden && Date.now() - last >= ms) void refresh();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      window.clearInterval(id);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [ms, refresh, last]);

  return (
    <div className="autorefresh" role="group" aria-label="자동 새로고침">
      <label className="autorefresh__label">
        <span>자동 새로고침</span>
        <select className="autorefresh__select" value={ms} onChange={(e) => writeRefreshMs(Number(e.target.value))}>
          {REFRESH_OPTIONS.map((o) => (
            <option key={o.ms} value={o.ms}>
              {o.label}
            </option>
          ))}
        </select>
      </label>
      <button
        type="button"
        className="btn btn--ghost btn--sm"
        onClick={() => void refresh()}
        disabled={busy}
        aria-label="지금 새로고침"
        title="지금 새로고침"
      >
        <span className={busy ? 'autorefresh__spin is-busy' : 'autorefresh__spin'} aria-hidden="true">
          ↻
        </span>
      </button>
      <span className="autorefresh__last" title="마지막 갱신 시각">
        <span className={ms === 0 ? 'autorefresh__dot is-off' : 'autorefresh__dot'} aria-hidden="true" />
        {fmtTime(last)}
      </span>
    </div>
  );
}
