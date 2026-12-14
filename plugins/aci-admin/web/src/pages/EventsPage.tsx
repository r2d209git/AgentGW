import { useState } from 'react';
import { EVENTS_POLL_MS, useEvents } from '../api/queries';
import type { AdminEvent } from '../api/types';
import { Drawer } from '../components/Drawer';
import { Badge, PageHeader, QueryState, severityTone } from '../components/ui';
import { fmtDateTime, fmtRelative, fmtTime } from '../lib/format';

export const KIND_LABEL: Record<string, string> = {
  alarm: '경보',
  denied: '거부',
  config_change: '설정 변경',
  directory: '디렉터리',
  ciba: '추가 인증(CIBA)',
  upstream_unknown: '업스트림 결과 불명',
};

export const SEVERITY_LABEL: Record<string, string> = {
  info: '정보',
  warning: '경고',
  error: '오류',
  critical: '심각',
};

function EventDetail({ e }: { e: AdminEvent }) {
  const rows: [string, string | null | undefined, boolean?][] = [
    ['ID', String(e.id), true],
    ['시각', fmtDateTime(e.ts)],
    ['종류', `${KIND_LABEL[e.kind] ?? e.kind} (${e.kind})`],
    ['심각도', `${SEVERITY_LABEL[e.severity] ?? e.severity} (${e.severity})`],
    ['코드', e.code, true],
    ['도구', e.tool, true],
    ['에이전트', e.agent, true],
    ['사용자 해시', e.user_hash, true],
  ];
  return (
    <>
      <dl className="kv kv--wide">
        {rows
          .filter(([, v]) => v)
          .map(([k, v, mono]) => (
            <div className="kv__row" key={k}>
              <dt>{k}</dt>
              <dd className={mono ? 'mono' : undefined}>{v}</dd>
            </div>
          ))}
      </dl>
      <h3 className="sub">메시지</h3>
      {/* server text is rendered as text only */}
      <pre className="code-block">{e.message}</pre>
    </>
  );
}

export function EventsPage() {
  const [kind, setKind] = useState('');
  const [severity, setSeverity] = useState('');
  const [live, setLive] = useState(true);
  const [selected, setSelected] = useState<AdminEvent | null>(null);
  const q = { kind: kind || undefined, severity: severity || undefined, limit: 200 };
  const { data, isLoading, error, refetch, dataUpdatedAt, isFetching } = useEvents(q, live);
  const events = data ?? [];

  return (
    <>
      <PageHeader index="03" title="이벤트·경보" lede="경보, 거부, 설정 변경, 디렉터리, CIBA, 업스트림 결과 불명 이벤트. 최신순." />
      <div className="toolbar" role="group" aria-label="필터">
        <label className="inline-field">
          <span>종류</span>
          <select className="input" value={kind} onChange={(e) => setKind(e.target.value)}>
            <option value="">전체</option>
            {Object.entries(KIND_LABEL).map(([k, l]) => (
              <option key={k} value={k}>
                {l}
              </option>
            ))}
          </select>
        </label>
        <label className="inline-field">
          <span>심각도</span>
          <select className="input" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">전체</option>
            {Object.entries(SEVERITY_LABEL).map(([k, l]) => (
              <option key={k} value={k}>
                {l}
              </option>
            ))}
          </select>
        </label>
        <label className="check">
          <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} />
          <span>실시간 ({EVENTS_POLL_MS / 1000}초마다)</span>
        </label>
        <p className="toolbar__status" aria-live="polite">
          {live && <span className={`pulse ${isFetching ? 'is-on' : ''}`} aria-hidden="true" />}
          {dataUpdatedAt ? `마지막 갱신 ${fmtTime(dataUpdatedAt)} · ${events.length}건` : ''}
        </p>
      </div>

      <QueryState isLoading={isLoading} error={error} isEmpty={events.length === 0} emptyText="조건에 맞는 이벤트가 없습니다." onRetry={() => void refetch()} />
      {events.length > 0 && (
        <div className="table-wrap">
          <table className="table table--rows">
            <caption className="sr-only">이벤트 목록, 최신순</caption>
            <thead>
              <tr>
                <th scope="col">시각</th>
                <th scope="col">심각도</th>
                <th scope="col">종류</th>
                <th scope="col">코드</th>
                <th scope="col">메시지</th>
                <th scope="col">도구</th>
                <th scope="col">
                  <span className="sr-only">상세</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {events.map((e) => (
                <tr key={String(e.id)} className={`sev-row sev-row--${severityTone(e.severity)}`}>
                  <td className="num" title={fmtDateTime(e.ts)}>
                    {fmtTime(e.ts)}
                    <span className="muted"> · {fmtRelative(e.ts)}</span>
                  </td>
                  <td>
                    <Badge tone={severityTone(e.severity)}>{SEVERITY_LABEL[e.severity] ?? e.severity}</Badge>
                  </td>
                  <td>{KIND_LABEL[e.kind] ?? e.kind}</td>
                  <td className="mono">{e.code}</td>
                  <td className="cell-clip">{e.message}</td>
                  <td className="mono">{e.tool ?? '—'}</td>
                  <td>
                    <button type="button" className="btn btn--ghost btn--sm" onClick={() => setSelected(e)}>
                      상세<span className="sr-only"> 이벤트 {String(e.id)}</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <Drawer open={selected !== null} title={selected ? `이벤트 ${String(selected.id)}` : ''} onClose={() => setSelected(null)}>
        {selected && <EventDetail e={selected} />}
      </Drawer>
    </>
  );
}
