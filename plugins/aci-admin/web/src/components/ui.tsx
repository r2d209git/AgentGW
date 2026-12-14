import { useEffect, useId, useState, type ReactNode } from 'react';
import { describeError } from '../api/client';
import type { HealthStatus } from '../api/types';

export type Tone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral';

const HEALTH_LABEL: Record<HealthStatus, string> = { ok: '정상', warn: '주의', danger: '장애', unknown: '알 수 없음' };

export function healthTone(s: HealthStatus | string | undefined): Tone {
  if (s === 'ok') return 'ok';
  if (s === 'warn') return 'warn';
  if (s === 'danger' || s === 'error') return 'danger';
  return 'neutral';
}

export function severityTone(s: string): Tone {
  if (s === 'critical' || s === 'error') return 'danger';
  if (s === 'warn' || s === 'warning') return 'warn';
  if (s === 'info') return 'info';
  return 'neutral';
}

export function resultTone(r: string | undefined): Tone {
  if (r === 'ok') return 'ok';
  if (r === 'denied') return 'warn';
  if (r === 'tool_error' || r === 'upstream_error' || r === 'unknown' || r === 'receipt_failed') return 'danger';
  return 'neutral';
}

/** Coloured status label. Always carries text, so colour is never the only signal. */
export function Badge({ tone = 'neutral', children }: { tone?: Tone; children: ReactNode }) {
  return <span className={`badge badge--${tone}`}>{children}</span>;
}

export function HealthBadge({ status }: { status: HealthStatus | string | undefined }) {
  const key = (status ?? 'unknown') as HealthStatus;
  return <Badge tone={healthTone(key)}>{HEALTH_LABEL[key] ?? String(status)}</Badge>;
}

type PageHeaderProps = { index: string; title: string; lede?: ReactNode; actions?: ReactNode };

export function PageHeader({ index, title, lede, actions }: PageHeaderProps) {
  return (
    <header className="page-header">
      <div>
        <p className="page-header__index" aria-hidden="true">
          {index}
        </p>
        <h1>{title}</h1>
        {lede && <p className="page-header__lede">{lede}</p>}
      </div>
      {actions && <div className="page-header__actions">{actions}</div>}
    </header>
  );
}

type SectionProps = { title: string; aside?: ReactNode; children: ReactNode; className?: string };

/** Hairline-ruled section with an uppercase label; uses aria-labelledby for a named region. */
export function Section({ title, aside, children, className }: SectionProps) {
  const id = useId();
  return (
    <section className={`section ${className ?? ''}`} aria-labelledby={id}>
      <div className="section__head">
        <h2 id={id} className="section__title">
          {title}
        </h2>
        {aside && <div className="section__aside">{aside}</div>}
      </div>
      {children}
    </section>
  );
}

type KpiProps = { label: string; value: string; unit?: string; tone?: Tone; hint?: string };

export function Kpi({ label, value, unit, tone = 'neutral', hint }: KpiProps) {
  return (
    <div className={`kpi kpi--${tone}`}>
      <dt className="kpi__label">{label}</dt>
      <dd className="kpi__value">
        <span className="num">{value}</span>
        {unit && <span className="kpi__unit">{unit}</span>}
      </dd>
      {hint && <dd className="kpi__hint">{hint}</dd>}
    </div>
  );
}

type QueryStateProps = { isLoading: boolean; error: unknown; isEmpty?: boolean; emptyText?: string; onRetry?: () => void };

/** Loading / error / empty placeholder. Returns null when content should render. */
export function QueryState({ isLoading, error, isEmpty, emptyText = '표시할 데이터가 없습니다.', onRetry }: QueryStateProps) {
  if (isLoading) {
    return (
      <p className="state state--loading" role="status">
        불러오는 중…
      </p>
    );
  }
  if (error) {
    return (
      <div className="state state--error" role="alert">
        <p>{describeError(error)}</p>
        {onRetry && (
          <button type="button" className="btn btn--ghost" onClick={onRetry}>
            다시 시도
          </button>
        )}
      </div>
    );
  }
  if (isEmpty) return <p className="state state--empty">{emptyText}</p>;
  return null;
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <p className="note note--danger" role="alert">
      {describeError(error)}
    </p>
  );
}

export function CopyButton({ text, label = '복사' }: { text: string; label?: string }) {
  const [state, setState] = useState<'idle' | 'done' | 'fail'>('idle');
  useEffect(() => {
    if (state === 'idle') return;
    const t = setTimeout(() => setState('idle'), 1600);
    return () => clearTimeout(t);
  }, [state]);
  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState('done');
    } catch {
      setState('fail');
    }
  };
  const shown = state === 'done' ? '복사됨' : state === 'fail' ? '복사 실패' : label;
  return (
    <button type="button" className="btn btn--ghost btn--sm" onClick={handleCopy}>
      <span aria-live="polite">{shown}</span>
    </button>
  );
}

export interface BarItem {
  key: string;
  label: string;
  value: number;
  tone?: Tone;
}

/** Horizontal bar list rendered as a table (the bars are decorative; numbers carry the data). */
export function BarList({ items, caption, valueLabel = '건수', format }: {
  items: BarItem[];
  caption: string;
  valueLabel?: string;
  format: (n: number) => string;
}) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <table className="barlist">
      <caption className="sr-only">{caption}</caption>
      <thead className="sr-only">
        <tr>
          <th scope="col">항목</th>
          <th scope="col">{valueLabel}</th>
        </tr>
      </thead>
      <tbody>
        {items.map((i) => (
          <tr key={i.key}>
            <th scope="row" className="barlist__label">
              <span className="barlist__text">{i.label}</span>
              <span className="barlist__track" aria-hidden="true">
                <span
                  className={`barlist__bar barlist__bar--${i.tone ?? 'neutral'}`}
                  style={{ transform: `scaleX(${i.value / max})` }}
                />
              </span>
            </th>
            <td className="num">{format(i.value)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function LockNote({ children }: { children: ReactNode }) {
  return (
    <p className="lock-note">
      <span aria-hidden="true" className="lock-note__icon">
        ⊘
      </span>
      {children}
    </p>
  );
}

/** Segmented control backed by radio inputs (keyboard: arrows). */
export function Segmented<T extends string>({ legend, value, options, onChange }: {
  legend: string;
  value: T;
  options: readonly { value: T; label: string }[];
  onChange: (v: T) => void;
}) {
  const name = useId();
  return (
    <fieldset className="segmented">
      <legend className="sr-only">{legend}</legend>
      {options.map((o) => (
        <label key={o.value} className={`segmented__opt ${o.value === value ? 'is-on' : ''}`}>
          <input
            type="radio"
            name={name}
            value={o.value}
            checked={o.value === value}
            onChange={() => onChange(o.value)}
          />
          <span>{o.label}</span>
        </label>
      ))}
    </fieldset>
  );
}
