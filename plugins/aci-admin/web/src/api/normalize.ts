/**
 * Converts raw admin API payloads into the UI types. The server is the source of
 * truth for field names (aci_gateway.observability.queries); anything missing or
 * of an unexpected type degrades to "unknown" instead of crashing a screen.
 */
import type { FieldError, HealthStatus, Overview, ReceiptDetail, SecurityWarning, Timestamp, ToolCount, ValidateResult } from './types';

type Raw = Record<string, unknown>;

const isRec = (v: unknown): v is Raw => typeof v === 'object' && v !== null && !Array.isArray(v);
const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? v : null);
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null);
const ts = (v: unknown): Timestamp => (typeof v === 'number' || typeof v === 'string' ? v : 0);

/** Upstream health from its error rate over 5 minutes. */
export function upstreamStatus(errorPct: number | null, total: number): HealthStatus {
  if (errorPct === null || total === 0) return 'unknown';
  if (errorPct >= 20) return 'danger';
  if (errorPct >= 5) return 'warn';
  return 'ok';
}

function normalizeUpstream(raw: unknown): Overview['upstream'] {
  const r = isRec(raw) ? raw : {};
  const outcomes: Record<string, number> = {};
  for (const [k, v] of Object.entries(r)) {
    if (typeof v === 'number' && k !== 'error_pct_5m' && k !== 'p95_ms') outcomes[k] = v;
  }
  if (isRec(r['outcomes'])) {
    for (const [k, v] of Object.entries(r['outcomes'])) if (typeof v === 'number') outcomes[k] = v;
  }
  const total = Object.values(outcomes).reduce((a, b) => a + b, 0);
  const errorPct = num(r['error_pct_5m']);
  const given = str(r['status']);
  return {
    status: (given as HealthStatus | null) ?? upstreamStatus(errorPct, total),
    type: str(r['type']) ?? undefined,
    outcomes,
    error_pct_5m: errorPct,
    p95_ms: num(r['p95_ms']),
    last_error: str(r['last_error']),
  };
}

function normalizeState(raw: unknown): Overview['state'] {
  const r = isRec(raw) ? raw : {};
  const ok = r['ok'];
  const given = str(r['status']);
  const keys: Record<string, number> = {};
  if (isRec(r['keys'])) for (const [k, v] of Object.entries(r['keys'])) if (typeof v === 'number') keys[k] = v;
  return {
    status: (given as HealthStatus | null) ?? (ok === true ? 'ok' : ok === false ? 'danger' : 'unknown'),
    backend: str(r['backend']) ?? '—',
    ping_ms: num(r['ping_ms']),
    keys,
    errors_total: num(r['errors_total']) ?? undefined,
    last_error: str(r['error']) ?? str(r['last_error']),
  };
}

function normalizeTopTools(raw: unknown): ToolCount[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRec).map((t) => ({
    tool: str(t['tool']) ?? str(t['key']) ?? '?',
    count: num(t['count']) ?? num(t['calls']) ?? 0,
    error_pct: num(t['error_pct']) ?? undefined,
  }));
}

export function normalizeOverview(raw: unknown): Overview {
  const r = isRec(raw) ? raw : {};
  const rps = isRec(r['req_per_s']) ? r['req_per_s'] : {};
  const lat = isRec(r['latency_ms']) ? r['latency_ms'] : {};
  const head = isRec(r['receipt_chain_head']) ? r['receipt_chain_head'] : isRec(r['receipt_head']) ? r['receipt_head'] : null;
  const denials: Record<string, number> = {};
  if (isRec(r['denials_by_reason'])) {
    for (const [k, v] of Object.entries(r['denials_by_reason'])) if (typeof v === 'number') denials[k] = v;
  }
  return {
    uptime_s: num(r['uptime_s']) ?? 0,
    version: str(r['version']) ?? '?',
    config_sha: str(r['config_sha']) ?? '',
    req_per_s: { '1m': num(rps['1m']) ?? 0, '5m': num(rps['5m']) ?? 0, '1h': num(rps['1h']) ?? 0 },
    error_pct: num(r['error_pct']) ?? num(r['error_pct_1h']) ?? 0,
    latency_ms: { p50: num(lat['p50']), p95: num(lat['p95']), p99: num(lat['p99']) },
    top_tools: normalizeTopTools(r['top_tools']),
    denials_by_reason: denials,
    alarms_24h: num(r['alarms_24h']) ?? 0,
    upstream: normalizeUpstream(r['upstream']),
    state: normalizeState(r['state']),
    receipt_chain_head: head
      ? {
          id: str(head['id']) ?? '?',
          ts: ts(head['ts']),
          hash: str(head['hash']) ?? undefined,
          seq: num(head['seq']) ?? undefined,
          count: num(head['count']) ?? undefined,
        }
      : null,
  };
}

/** GET /receipts/{id} returns {id, seq, ts, prev, claims, jws}; summary fields come from the claims. */
export function normalizeReceiptDetail(raw: unknown): ReceiptDetail {
  const r = isRec(raw) ? raw : {};
  const claims = isRec(r['claims']) ? r['claims'] : {};
  const pick = (k: string): string | undefined => str(r[k]) ?? str(claims[k]) ?? undefined;
  return {
    id: str(r['id']) ?? '?',
    seq: num(r['seq']) ?? undefined,
    ts: ts(r['ts'] ?? claims['iat']),
    tool: pick('tool'),
    result: pick('result'),
    agent: pick('agent'),
    user_hash: pick('user_hash'),
    price_krw: num(r['price_krw']),
    hash: pick('hash'),
    prev: str(r['prev']) ?? (r['prev'] === null ? null : undefined),
    claims,
    jws: str(r['jws']) ?? '',
  };
}

/** Security warnings may arrive as plain strings or as {code?, path?, message} objects. */
export function normalizeSecurityWarnings(raw: unknown): SecurityWarning[] {
  if (!Array.isArray(raw)) return [];
  const out: SecurityWarning[] = [];
  for (const w of raw) {
    if (typeof w === 'string') {
      if (w) out.push({ message: w });
    } else if (isRec(w)) {
      const message = str(w['message']) ?? str(w['detail']) ?? str(w['code']) ?? str(w['path']);
      if (!message) continue;
      out.push({ code: str(w['code']) ?? undefined, path: str(w['path']) ?? undefined, message });
    }
  }
  return out;
}

function normalizeFieldErrors(raw: unknown): FieldError[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRec).map((e) => ({ path: str(e['path']) ?? '', message: str(e['message']) ?? String(e['message'] ?? '') }));
}

/** POST /config/validate → ValidateResult (tolerates missing optional parts). */
export function normalizeValidateResult(raw: unknown): ValidateResult {
  const r = isRec(raw) ? raw : {};
  const errors = normalizeFieldErrors(r['errors']);
  return {
    ok: r['ok'] === true && errors.length === 0,
    errors,
    diff: str(r['diff']) ?? '',
    warnings: Array.isArray(r['warnings']) ? r['warnings'].map((w) => (typeof w === 'string' ? w : JSON.stringify(w))) : [],
    security_warnings: normalizeSecurityWarnings(r['security_warnings']),
  };
}

/** Audit `security_ack`: a JSON-encoded list (or a list, or a bare string) → list of messages. */
export function parseSecurityAck(raw: unknown): string[] {
  if (raw === null || raw === undefined || raw === '') return [];
  let v: unknown = raw;
  if (typeof raw === 'string') {
    try {
      v = JSON.parse(raw);
    } catch {
      return [raw];
    }
  }
  return normalizeSecurityWarnings(Array.isArray(v) ? v : [v]).map((w) => w.message);
}
