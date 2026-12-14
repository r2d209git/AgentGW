import type { Timestamp } from '../api/types';

const NUM = new Intl.NumberFormat('ko-KR');
const DEC1 = new Intl.NumberFormat('ko-KR', { minimumFractionDigits: 1, maximumFractionDigits: 1 });
const DEC2 = new Intl.NumberFormat('ko-KR', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const DASH = '—';

/** Epoch seconds (or ms if obviously ms) or ISO string -> Date. */
export function toDate(ts: Timestamp | null | undefined): Date | null {
  if (ts === null || ts === undefined || ts === '') return null;
  if (typeof ts === 'number') {
    const ms = ts > 1e12 ? ts : ts * 1000;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  const asNum = Number(ts);
  if (!Number.isNaN(asNum) && /^\d+(\.\d+)?$/.test(ts)) return toDate(asNum);
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function toEpochSeconds(ts: Timestamp): number {
  const d = toDate(ts);
  return d ? d.getTime() / 1000 : Number.NaN;
}

const pad = (n: number) => String(n).padStart(2, '0');

/** "2026-12-14 13:05:09" in local time. */
export function fmtDateTime(ts: Timestamp | null | undefined): string {
  const d = toDate(ts);
  if (!d) return DASH;
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(
    d.getMinutes(),
  )}:${pad(d.getSeconds())}`;
}

export function fmtTime(ts: Timestamp | null | undefined): string {
  const d = toDate(ts);
  if (!d) return DASH;
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** Relative time in Korean: "3분 전", "2시간 후". */
export function fmtRelative(ts: Timestamp | null | undefined, now: number = Date.now()): string {
  const d = toDate(ts);
  if (!d) return DASH;
  const diffS = Math.round((d.getTime() - now) / 1000);
  const abs = Math.abs(diffS);
  const suffix = diffS <= 0 ? '전' : '후';
  if (abs < 5) return '방금';
  if (abs < 60) return `${abs}초 ${suffix}`;
  if (abs < 3600) return `${Math.floor(abs / 60)}분 ${suffix}`;
  if (abs < 86400) return `${Math.floor(abs / 3600)}시간 ${suffix}`;
  return `${Math.floor(abs / 86400)}일 ${suffix}`;
}

export function fmtDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return DASH;
  const s = Math.max(0, Math.floor(seconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}일 ${h}시간`;
  if (h > 0) return `${h}시간 ${m}분`;
  if (m > 0) return `${m}분 ${s % 60}초`;
  return `${s}초`;
}

export function fmtInt(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return DASH;
  return NUM.format(Math.round(n));
}

export function fmtRate(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return DASH;
  return n >= 100 ? NUM.format(Math.round(n)) : DEC2.format(n);
}

export function fmtPct(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return DASH;
  return `${DEC1.format(n)}%`;
}

export function fmtMs(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return DASH;
  if (n >= 1000) return `${DEC2.format(n / 1000)} s`;
  return `${n >= 100 ? NUM.format(Math.round(n)) : DEC1.format(n)} ms`;
}

export function fmtKrw(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return DASH;
  return `${NUM.format(n)}원`;
}

export function shortHash(h: string | null | undefined, len = 10): string {
  if (!h) return DASH;
  return h.length > len ? `${h.slice(0, len)}…` : h;
}

/** Local date input value (YYYY-MM-DD) for a Date. */
export function toDateInput(d: Date): string {
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}
