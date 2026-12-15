import { useEffect, useMemo, useRef, useSyncExternalStore } from 'react';
import uPlot from 'uplot';
import 'uplot/dist/uPlot.min.css';
import type { TimeseriesPoint } from '../api/types';
import { cssVar } from '../lib/theme';
import { fmtDateTime, toEpochSeconds } from '../lib/format';

export interface ChartSeries {
  label: string;
  points: TimeseriesPoint[];
  /** CSS variable for the stroke colour, e.g. "--c-ink" */
  colorVar: string;
  format: (n: number | null) => string;
}

type Props = {
  title: string;
  series: ChartSeries[];
  height?: number;
};

function subscribeTheme(cb: () => void): () => void {
  const mq = window.matchMedia('(prefers-color-scheme: dark)');
  mq.addEventListener?.('change', cb);
  window.addEventListener('agentgw-theme-change', cb);
  return () => {
    mq.removeEventListener?.('change', cb);
    window.removeEventListener('agentgw-theme-change', cb);
  };
}

function themeSnapshot(): string {
  return `${document.documentElement.getAttribute('data-theme') ?? 'system'}:${
    window.matchMedia('(prefers-color-scheme: dark)').matches ? 'd' : 'l'
  }`;
}

/** Aligns all series on the union of their timestamps (uPlot needs one shared x array). */
export function alignSeries(series: ChartSeries[]): [number[], ...(number | null)[][]] {
  const xs = new Set<number>();
  for (const s of series) for (const p of s.points) xs.add(toEpochSeconds(p.t));
  const x = [...xs].filter(Number.isFinite).sort((a, b) => a - b);
  const ys = series.map((s) => {
    const byT = new Map<number, number | null>();
    for (const p of s.points) byT.set(toEpochSeconds(p.t), p.value);
    return x.map((t) => byT.get(t) ?? null);
  });
  return [x, ...ys];
}

const DENSE_POINTS = 48;

/** True when a line alone would hide data: few points, or mostly gaps between values. */
export function isSparse(ys: (number | null)[]): boolean {
  if (ys.length <= DENSE_POINTS) return true;
  const present = ys.filter((v) => v !== null).length;
  return present / ys.length < 0.5;
}

/**
 * Time-series line chart (uPlot, canvas) with a text alternative:
 * a summary for screen readers and a collapsible data table.
 */
export function TimeChart({ title, series, height = 200 }: Props) {
  const host = useRef<HTMLDivElement>(null);
  const theme = useSyncExternalStore(subscribeTheme, themeSnapshot, () => 'ssr');
  const data = useMemo(() => alignSeries(series), [series]);
  const empty = data[0].length === 0;

  useEffect(() => {
    const el = host.current;
    if (!el || empty) return;
    const ink3 = cssVar('--c-ink-3');
    const rule = cssVar('--c-rule');
    const font = `11px ${cssVar('--font-mono', 'monospace')}`;
    const axis = { stroke: ink3, grid: { stroke: rule, width: 1 }, ticks: { stroke: rule, width: 1 }, font };
    // A single series labels its y-axis in its own unit (e.g. "1.9 s"); several share plain numbers.
    const only = series.length === 1 ? series[0] : undefined;
    const yAxis = only ? { ...axis, values: (_u: uPlot, splits: number[]) => splits.map((v) => only.format(v)) } : axis;
    const opts: uPlot.Options = {
      width: Math.max(240, el.clientWidth),
      height,
      legend: { show: true, live: true },
      cursor: { drag: { x: false, y: false } },
      scales: { x: { time: true } },
      axes: [axis, { ...yAxis, size: 64 }],
      series: [
        { label: '시각', value: (_u, v) => (v === null ? '—' : fmtDateTime(v)) },
        ...series.map((s, i) => ({
          label: s.label,
          stroke: cssVar(s.colorVar),
          width: 1.5,
          // markers only where they help: isolated values in sparse series (idle latency buckets
          // are null) or short series; a dense line drawn with a dot per bucket reads as noise
          points: { show: isSparse(data[i + 1] ?? []), size: 5 },
          value: (_u: uPlot, v: number | null) => s.format(v),
        })),
      ],
    };
    const plot = new uPlot(opts, data as uPlot.AlignedData, el);
    const ro = new ResizeObserver(() => plot.setSize({ width: Math.max(240, el.clientWidth), height }));
    ro.observe(el);
    return () => {
      ro.disconnect();
      plot.destroy();
    };
  }, [data, series, height, theme, empty]);

  const summary = series
    .map((s) => {
      const vals = s.points.map((p) => p.value).filter((v): v is number => v !== null);
      if (vals.length === 0) return `${s.label}: 데이터 없음`;
      const last = vals[vals.length - 1] ?? null;
      return `${s.label}: 최근 ${s.format(last)}, 최대 ${s.format(Math.max(...vals))}`;
    })
    .join(' / ');

  return (
    <figure className="chart">
      <figcaption className="sr-only">
        {title}. {summary}
      </figcaption>
      {empty ? (
        <p className="state state--empty">이 기간의 데이터가 없습니다.</p>
      ) : (
        <div ref={host} className="chart__canvas" aria-hidden="true" />
      )}
      {!empty && (
        <details className="chart__table">
          <summary>데이터 표로 보기</summary>
          <div className="table-wrap table-wrap--short">
            <table className="table">
              <caption className="sr-only">{title}</caption>
              <thead>
                <tr>
                  <th scope="col">시각</th>
                  {series.map((s) => (
                    <th scope="col" key={s.label} className="num">
                      {s.label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {data[0].map((t, i) => (
                  <tr key={t}>
                    <td className="mono">{fmtDateTime(t)}</td>
                    {series.map((s, si) => (
                      <td key={s.label} className="num">
                        {s.format(data[si + 1]?.[i] ?? null)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </figure>
  );
}
