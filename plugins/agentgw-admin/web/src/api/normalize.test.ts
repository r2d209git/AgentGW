import { ApiError } from './client';
import { normalizeOverview, normalizeReceiptDetail, normalizeSecurityWarnings, normalizeValidateResult, upstreamStatus } from './normalize';
import { rangeEpoch } from '../pages/TrafficPage';

// Shapes captured from the running admin API (restaurant demo), values synthetic.
const RAW_OVERVIEW = {
  uptime_s: 15.5,
  version: '0.2.0',
  config_sha: 'abc',
  req_per_s: { '1m': 0.267, '5m': 0.053, '1h': 0.004 },
  error_pct_1h: 2.5,
  latency_ms: { p50: 3.3, p95: 1900.0, p99: 2380.0 },
  top_tools: [{ tool: 'reservation.create', calls: 27 }],
  denials_by_reason: { rate_limited: 1, signature: 2 },
  alarms_24h: 0,
  upstream: { ok: 4, tool_error: 1, error_pct_5m: 0.0 },
  state: { backend: 'memory', ok: true, ping_ms: 0.0, keys: { idempotency: 4 } },
  receipt_head: { id: 'rcpt_x', seq: 44, ts: 1797226145 },
};

describe('normalizeOverview', () => {
  it('maps real server field names onto the UI model', () => {
    const o = normalizeOverview(RAW_OVERVIEW);
    expect(o.error_pct).toBe(2.5);
    expect(o.top_tools).toEqual([{ tool: 'reservation.create', count: 27, error_pct: undefined }]);
    expect(o.upstream.status).toBe('ok');
    expect(o.upstream.outcomes).toEqual({ ok: 4, tool_error: 1 });
    expect(o.state.status).toBe('ok');
    expect(o.state.keys).toEqual({ idempotency: 4 });
    expect(o.receipt_chain_head).toMatchObject({ id: 'rcpt_x', seq: 44 });
  });

  it('degrades to unknown on missing or malformed parts', () => {
    const o = normalizeOverview({ state: { ok: false, error: 'redis down' }, upstream: 'bad', top_tools: 'x' });
    expect(o.state.status).toBe('danger');
    expect(o.state.last_error).toBe('redis down');
    expect(o.upstream.status).toBe('unknown');
    expect(o.top_tools).toEqual([]);
    expect(o.receipt_chain_head).toBeNull();
    expect(normalizeOverview(null).version).toBe('?');
  });

  it('grades upstream health by 5-minute error rate', () => {
    expect(upstreamStatus(null, 10)).toBe('unknown');
    expect(upstreamStatus(0, 0)).toBe('unknown');
    expect(upstreamStatus(1, 10)).toBe('ok');
    expect(upstreamStatus(5, 10)).toBe('warn');
    expect(upstreamStatus(25, 10)).toBe('danger');
  });
});

describe('normalizeReceiptDetail', () => {
  it('fills summary fields from claims', () => {
    const r = normalizeReceiptDetail({ id: 'rcpt_1', seq: 3, ts: 100, prev: null, claims: { tool: 't', result: 'ok', agent: 'a' }, jws: 'x.y.z' });
    expect(r).toMatchObject({ id: 'rcpt_1', seq: 3, tool: 't', result: 'ok', agent: 'a', prev: null, jws: 'x.y.z' });
  });
});

describe('ApiError.fieldErrors', () => {
  it('reads errors from a 422 body and ignores junk', () => {
    const e = new ApiError(422, 'agentgw_config_invalid', 'invalid', { errors: [{ path: 'tools.a.scope', message: 'bad' }, 'junk'] });
    expect(e.fieldErrors).toEqual([{ path: 'tools.a.scope', message: 'bad' }]);
    expect(new ApiError(500, 'x', 'y').fieldErrors).toEqual([]);
  });
});

describe('rangeEpoch', () => {
  it('sends epoch seconds for presets and whole local days for custom ranges', () => {
    const now = Date.UTC(2026, 0, 10, 12);
    expect(rangeEpoch('1d', '', '', now)).toEqual({ from: now / 1000 - 86400, to: now / 1000 });
    const c = rangeEpoch('custom', '2026-01-01', '2026-01-02', now);
    expect(c.to - c.from).toBe(2 * 86400);
    expect(Number.isInteger(c.from)).toBe(true);
  });
});

describe('normalizeSecurityWarnings / normalizeValidateResult', () => {
  it('accepts strings and objects, drops junk', () => {
    expect(normalizeSecurityWarnings(['a', '', 3, null, { code: 'c' }, { path: 'p', message: 'm' }, {}])).toEqual([
      { message: 'a' },
      { code: 'c', path: undefined, message: 'c' },
      { code: undefined, path: 'p', message: 'm' },
    ]);
    expect(normalizeSecurityWarnings('x')).toEqual([]);
  });

  it('defaults missing parts and never reports ok with errors', () => {
    const r = normalizeValidateResult({ ok: true, errors: [{ path: 'a', message: 'b' }] });
    expect(r.ok).toBe(false);
    expect(r).toMatchObject({ diff: '', warnings: [], security_warnings: [] });
  });
});
