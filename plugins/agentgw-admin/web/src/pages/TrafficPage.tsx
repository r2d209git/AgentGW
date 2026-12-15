import { useMemo, useState } from 'react';
import { useTimeseries, useUsage } from '../api/queries';
import type { TimeWindow, UsageGroupBy, UsageRow } from '../api/types';
import { TimeChart, type ChartSeries } from '../components/TimeChart';
import { PageHeader, QueryState, Section, Segmented } from '../components/ui';
import { downloadCsv, toCsv } from '../lib/csv';
import { fmtInt, fmtKrw, fmtPct, toDateInput } from '../lib/format';

type Range = '1d' | '7d' | '30d' | 'custom';

const RANGES = [
  { value: '1d', label: '24시간' },
  { value: '7d', label: '7일' },
  { value: '30d', label: '30일' },
  { value: 'custom', label: '직접 지정' },
] as const;

const GROUPS = [
  { value: 'tool', label: '도구' },
  { value: 'agent', label: '에이전트' },
  { value: 'result', label: '결과' },
  { value: 'day', label: '일자' },
] as const;

const GROUP_LABEL: Record<UsageGroupBy, string> = { tool: '도구', agent: '에이전트', result: '결과', day: '일자' };
const DAYS: Record<Exclude<Range, 'custom'>, number> = { '1d': 1, '7d': 7, '30d': 30 };

const COLUMNS = ['calls', 'billable_calls', 'price_krw'] as const;
const COLUMN_LABEL: Record<(typeof COLUMNS)[number], string> = {
  calls: '호출',
  billable_calls: '과금 대상 호출',
  price_krw: '과금(원)',
};

/** Range as epoch seconds. Custom dates are local midnight .. end of the "to" day. */
export function rangeEpoch(range: Range, from: string, to: string, now = Date.now()): { from: number; to: number } {
  if (range === 'custom') {
    const f = new Date(`${from}T00:00:00`).getTime();
    const t = new Date(`${to}T00:00:00`).getTime() + 86400_000;
    return { from: Math.floor(f / 1000), to: Math.floor(t / 1000) };
  }
  return { from: Math.floor((now - DAYS[range] * 86400_000) / 1000), to: Math.floor(now / 1000) };
}

function totals(rows: UsageRow[]): UsageRow {
  const sum = (k: (typeof COLUMNS)[number]) => rows.reduce((a, r) => a + (r[k] ?? 0), 0);
  return { key: '합계', calls: sum('calls'), billable_calls: sum('billable_calls'), price_krw: sum('price_krw') };
}

const billablePct = (r: UsageRow) => (r.calls ? ((r.billable_calls ?? 0) / r.calls) * 100 : null);

export function TrafficPage() {
  const today = toDateInput(new Date());
  const weekAgo = toDateInput(new Date(Date.now() - 7 * 86400_000));
  const [range, setRange] = useState<Range>('7d');
  const [from, setFrom] = useState(weekAgo);
  const [to, setTo] = useState(today);
  const [groupBy, setGroupBy] = useState<UsageGroupBy>('tool');

  const customInvalid = range === 'custom' && (!from || !to || from > to);
  // round "now" to the minute so the query key is stable between renders
  const nowMin = Math.floor(Date.now() / 60_000) * 60_000;
  const dates = useMemo(() => rangeEpoch(range, from, to, nowMin), [range, from, to, nowMin]);
  const usage = useUsage({ ...dates, group_by: groupBy, limit: 500 });
  const chartWindow: TimeWindow = range === '1d' ? '24h' : '7d';
  const req = useTimeseries('requests', chartWindow);
  const den = useTimeseries('denials', chartWindow);
  const series = useMemo<ChartSeries[]>(
    () => [
      { label: '요청', points: req.data ?? [], colorVar: '--c-ink', format: (n) => fmtInt(n) },
      { label: '거부', points: den.data ?? [], colorVar: '--c-warn', format: (n) => fmtInt(n) },
    ],
    [req.data, den.data],
  );

  const rows = usage.data ?? [];
  const total = totals(rows);

  const handleExport = () => {
    const csv = toCsv(
      [GROUP_LABEL[groupBy], ...COLUMNS.map((c) => COLUMN_LABEL[c])],
      rows.map((r) => [r.key, ...COLUMNS.map((c) => r[c] ?? '')]),
    );
    downloadCsv(`agentgw-usage-${groupBy}-${toDateInput(new Date())}.csv`, csv);
  };

  return (
    <>
      <PageHeader index="02" title="트래픽·사용량" lede="기간과 묶음 기준을 골라 사용량을 집계합니다. 표는 CSV로 내보낼 수 있습니다." />
      <div className="toolbar" role="group" aria-label="조회 조건">
        <Segmented legend="기간" value={range} options={RANGES} onChange={setRange} />
        {range === 'custom' && (
          <div className="toolbar__dates">
            <label className="inline-field">
              <span>시작</span>
              <input type="date" className="input" value={from} max={to} onChange={(e) => setFrom(e.target.value)} />
            </label>
            <label className="inline-field">
              <span>끝</span>
              <input type="date" className="input" value={to} min={from} onChange={(e) => setTo(e.target.value)} />
            </label>
          </div>
        )}
        <Segmented legend="묶음 기준" value={groupBy} options={GROUPS} onChange={setGroupBy} />
      </div>
      {customInvalid && (
        <p className="note note--warn" role="alert">
          시작일이 종료일보다 늦습니다.
        </p>
      )}

      <Section title={`요청 추이 (${chartWindow === '24h' ? '24시간' : '7일'})`}>
        <QueryState isLoading={req.isLoading} error={req.error} onRetry={() => void req.refetch()} />
        {req.data && <TimeChart title="요청과 거부 추이" series={series} height={220} />}
      </Section>

      <Section
        title={`${GROUP_LABEL[groupBy]}별 사용량`}
        aside={
          <button type="button" className="btn btn--ghost btn--sm" onClick={handleExport} disabled={rows.length === 0}>
            CSV 내보내기
          </button>
        }
      >
        <QueryState
          isLoading={usage.isLoading}
          error={usage.error}
          isEmpty={rows.length === 0}
          onRetry={() => void usage.refetch()}
        />
        {rows.length > 0 && (
          <div className="table-wrap">
            <table className="table">
              <caption className="sr-only">{GROUP_LABEL[groupBy]}별 사용량 집계</caption>
              <thead>
                <tr>
                  <th scope="col">{GROUP_LABEL[groupBy]}</th>
                  {COLUMNS.map((c) => (
                    <th scope="col" key={c} className="num">
                      {COLUMN_LABEL[c]}
                    </th>
                  ))}
                  <th scope="col" className="num" title="과금 대상 호출 ÷ 전체 호출. 거부된 호출은 과금되지 않습니다.">
                    과금 비율
                  </th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.key}>
                    <td className="mono">{r.key}</td>
                    {COLUMNS.map((c) => (
                      <td key={c} className="num">
                        {c === 'price_krw' ? fmtKrw(r[c] ?? null) : fmtInt(r[c] ?? null)}
                      </td>
                    ))}
                    <td className="num">{fmtPct(billablePct(r))}</td>
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <th scope="row">합계</th>
                  {COLUMNS.map((c) => (
                    <td key={c} className="num">
                      {c === 'price_krw' ? fmtKrw(total[c] ?? null) : fmtInt(total[c] ?? null)}
                    </td>
                  ))}
                  <td className="num">{fmtPct(billablePct(total))}</td>
                </tr>
              </tfoot>
            </table>
          </div>
        )}
      </Section>
    </>
  );
}
