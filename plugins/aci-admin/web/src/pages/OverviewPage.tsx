import { useMemo, useState } from 'react';
import { Link } from 'react-router';
import { useDirectories, useOverview, useTimeseries } from '../api/queries';
import type { DirectoryStatus, Overview, TimeWindow } from '../api/types';
import { TimeChart, type ChartSeries } from '../components/TimeChart';
import { BarList, Badge, HealthBadge, Kpi, PageHeader, QueryState, Section, Segmented, type Tone } from '../components/ui';
import { fmtDateTime, fmtDuration, fmtInt, fmtMs, fmtPct, fmtRate, shortHash } from '../lib/format';

const WINDOWS = [
  { value: '1h', label: '1시간' },
  { value: '24h', label: '24시간' },
  { value: '7d', label: '7일' },
] as const;

export const DENIAL_LABEL: Record<string, string> = {
  limit: '한도 초과',
  step_up_denied: '추가 인증 거절',
  scope: '스코프 부족',
  signature: '서명 오류',
  token: '토큰 오류',
  dpop: 'DPoP 오류',
  rate_limited: '속도 제한',
  other: '기타',
};

function errorTone(pct: number): Tone {
  if (pct >= 5) return 'danger';
  if (pct >= 1) return 'warn';
  return 'ok';
}

function Kpis({ o }: { o: Overview }) {
  const denials = Object.values(o.denials_by_reason).reduce((a, b) => a + b, 0);
  return (
    <dl className="kpis">
      <Kpi label="요청/초 (1분)" value={fmtRate(o.req_per_s['1m'])} hint={`5분 ${fmtRate(o.req_per_s['5m'])} · 1시간 ${fmtRate(o.req_per_s['1h'])}`} />
      <Kpi label="오류율 (1시간)" value={fmtPct(o.error_pct)} tone={errorTone(o.error_pct)} />
      <Kpi label="지연 p95" value={fmtMs(o.latency_ms.p95)} hint={`p50 ${fmtMs(o.latency_ms.p50)} · p99 ${fmtMs(o.latency_ms.p99)}`} />
      <Kpi label="거부 (1시간)" value={fmtInt(denials)} tone={denials > 0 ? 'warn' : 'neutral'} />
      <Kpi label="경보 (24시간)" value={fmtInt(o.alarms_24h)} tone={o.alarms_24h > 0 ? 'danger' : 'ok'} />
    </dl>
  );
}

function TrafficCharts() {
  const [win, setWin] = useState<TimeWindow>('1h');
  const req = useTimeseries('requests', win, true);
  const err = useTimeseries('errors', win, true);
  const p95 = useTimeseries('latency_p95', win, true);
  const traffic = useMemo<ChartSeries[]>(
    () => [
      { label: '요청', points: req.data ?? [], colorVar: '--c-ink', format: (n) => fmtInt(n) },
      { label: '오류', points: err.data ?? [], colorVar: '--c-danger', format: (n) => fmtInt(n) },
    ],
    [req.data, err.data],
  );
  const latency = useMemo<ChartSeries[]>(
    () => [{ label: 'p95', points: p95.data ?? [], colorVar: '--c-signal', format: (n) => fmtMs(n) }],
    [p95.data],
  );
  const loading = req.isLoading || err.isLoading;
  return (
    <Section title="트래픽과 지연" aside={<Segmented legend="기간" value={win} options={WINDOWS} onChange={setWin} />}>
      <div className="grid grid--2">
        <div>
          <h3 className="sub">요청·오류 (버킷당 건수)</h3>
          <QueryState isLoading={loading} error={req.error ?? err.error} onRetry={() => void req.refetch()} />
          {!loading && !req.error && <TimeChart title="요청과 오류 추이" series={traffic} />}
        </div>
        <div>
          <h3 className="sub">지연 p95</h3>
          <QueryState isLoading={p95.isLoading} error={p95.error} onRetry={() => void p95.refetch()} />
          {!p95.isLoading && !p95.error && <TimeChart title="p95 지연 추이" series={latency} />}
        </div>
      </div>
    </Section>
  );
}

function directoryHealth(dirs: DirectoryStatus[] | undefined) {
  if (!dirs) return { status: 'unknown' as const, text: '—' };
  const bad = dirs.filter((d) => d.stale || d.last_error).length;
  const status = dirs.length === 0 ? 'unknown' : bad === 0 ? 'ok' : bad === dirs.length ? 'danger' : 'warn';
  return { status, text: `${dirs.length}개 중 ${bad}개 이상` };
}

function Health({ o }: { o: Overview }) {
  const dirs = useDirectories();
  const dh = directoryHealth(dirs.data);
  const head = o.receipt_chain_head;
  return (
    <Section title="구성 요소 상태">
      <div className="health">
        <article className="health__cell">
          <h3>업스트림</h3>
          <HealthBadge status={o.upstream.status} />
          <dl className="kv">
            {o.upstream.type && (
              <>
                <dt>유형</dt>
                <dd>{o.upstream.type}</dd>
              </>
            )}
            <dt>오류율 (5분)</dt>
            <dd className="num">{fmtPct(o.upstream.error_pct_5m ?? null)}</dd>
            {o.upstream.outcomes &&
              Object.entries(o.upstream.outcomes).map(([k, v]) => (
                <div className="kv__row" key={k}>
                  <dt className="mono">{k}</dt>
                  <dd className="num">{fmtInt(v)}</dd>
                </div>
              ))}
          </dl>
          {o.upstream.last_error && <p className="health__err">{o.upstream.last_error}</p>}
        </article>
        <article className="health__cell">
          <h3>상태 저장소</h3>
          <HealthBadge status={o.state.status} />
          <dl className="kv">
            <dt>백엔드</dt>
            <dd>{o.state.backend}</dd>
            <dt>ping</dt>
            <dd className="num">{fmtMs(o.state.ping_ms ?? null)}</dd>
            {o.state.errors_total !== undefined && (
              <>
                <dt>오류 누계</dt>
                <dd className="num">{fmtInt(o.state.errors_total)}</dd>
              </>
            )}
            {o.state.keys &&
              Object.entries(o.state.keys).map(([k, v]) => (
                <div className="kv__row" key={k}>
                  <dt className="mono">{k}</dt>
                  <dd className="num">{fmtInt(v)}</dd>
                </div>
              ))}
          </dl>
          {o.state.last_error && <p className="health__err">{o.state.last_error}</p>}
        </article>
        <article className="health__cell">
          <h3>키 디렉터리</h3>
          <HealthBadge status={dh.status} />
          <p className="health__text">{dirs.data ? `${dh.text}(만료·오류)` : '불러오는 중…'}</p>
          <Link to="/agents" className="link">
            디렉터리 상세 →
          </Link>
        </article>
        <article className="health__cell">
          <h3>영수증 체인</h3>
          {head ? <Badge tone="ok">헤드 있음</Badge> : <Badge>영수증 없음</Badge>}
          {head && (
            <dl className="kv">
              <dt>최신 ID</dt>
              <dd className="mono break">{head.id}</dd>
              {head.seq !== undefined && (
                <>
                  <dt>순번</dt>
                  <dd className="num">{fmtInt(head.seq)}</dd>
                </>
              )}
              <dt>시각</dt>
              <dd className="num">{fmtDateTime(head.ts)}</dd>
              {head.hash && (
                <>
                  <dt>해시</dt>
                  <dd className="mono" title={head.hash}>
                    {shortHash(head.hash, 16)}
                  </dd>
                </>
              )}
              {head.count !== undefined && (
                <>
                  <dt>건수</dt>
                  <dd className="num">{fmtInt(head.count)}</dd>
                </>
              )}
            </dl>
          )}
          <Link to="/receipts" className="link">
            체인 검증 →
          </Link>
        </article>
      </div>
    </Section>
  );
}

export function OverviewPage() {
  const { data: o, isLoading, error, refetch } = useOverview();
  const lede = o ? (
    <>
      버전 <span className="mono">{o.version}</span> · 가동 {fmtDuration(o.uptime_s)} · 설정{' '}
      <span className="mono" title={o.config_sha}>
        {shortHash(o.config_sha, 12)}
      </span>
    </>
  ) : undefined;
  const denials = o
    ? Object.entries(o.denials_by_reason)
        .sort((a, b) => b[1] - a[1])
        .map(([k, v]) => ({ key: k, label: DENIAL_LABEL[k] ? `${DENIAL_LABEL[k]} (${k})` : k, value: v, tone: 'warn' as const }))
    : [];
  return (
    <>
      <PageHeader index="01" title="개요" lede={lede} />
      <QueryState isLoading={isLoading} error={error} onRetry={() => void refetch()} />
      {o && (
        <>
          <Kpis o={o} />
          <TrafficCharts />
          <div className="grid grid--2">
            <Section title="거부 사유 (1시간)">
              {denials.length === 0 ? (
                <p className="state state--empty">거부 없음</p>
              ) : (
                <BarList items={denials} caption="거부 사유별 건수" format={fmtInt} />
              )}
            </Section>
            <Section title="상위 도구">
              <table className="table">
                <caption className="sr-only">요청 수 상위 도구</caption>
                <thead>
                  <tr>
                    <th scope="col">도구</th>
                    <th scope="col" className="num">
                      요청
                    </th>
                    <th scope="col" className="num">
                      오류율
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {o.top_tools.map((t) => (
                    <tr key={t.tool}>
                      <td className="mono">{t.tool}</td>
                      <td className="num">{fmtInt(t.count)}</td>
                      <td className="num">{fmtPct(t.error_pct ?? null)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Section>
          </div>
          <Health o={o} />
        </>
      )}
    </>
  );
}
