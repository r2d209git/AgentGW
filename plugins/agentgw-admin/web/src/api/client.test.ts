import { describe, expect, it, vi } from 'vitest';
import { ApiError, asList, describeError, HttpApi } from './client';

function fakeFetch(status: number, body: unknown, capture?: { url?: string; init?: RequestInit }) {
  return vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
    if (capture) {
      capture.url = String(url);
      capture.init = init;
    }
    return new Response(body === undefined ? '' : JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  }) as unknown as typeof fetch;
}

describe('HttpApi', () => {
  it('sends the bearer token, no cookies, and parses JSON', async () => {
    const cap: { url?: string; init?: RequestInit } = {};
    const api = new HttpApi({ getToken: () => 'tok', fetchImpl: fakeFetch(200, { name: 'ops', role: 'viewer' }, cap) });
    await expect(api.session()).resolves.toEqual({ name: 'ops', role: 'viewer' });
    expect(cap.url).toBe('/admin/api/session');
    const headers = cap.init?.headers as Record<string, string>;
    expect(headers['Authorization']).toBe('Bearer tok');
    expect(cap.init?.credentials).toBe('omit');
  });

  it('sends If-Match and the comment on apply', async () => {
    const cap: { url?: string; init?: RequestInit } = {};
    const api = new HttpApi({ getToken: () => 't', fetchImpl: fakeFetch(200, { version_sha: 'new' }, cap) });
    await api.applyConfig({ limits: { rpm_per_user: 10 } }, '이유', 'abc');
    expect(cap.init?.method).toBe('PUT');
    expect((cap.init?.headers as Record<string, string>)['If-Match']).toBe('abc');
    expect(JSON.parse(String(cap.init?.body))).toEqual({ config: { limits: { rpm_per_user: 10 } }, comment: '이유' });
  });

  it('builds query strings and skips empty values', async () => {
    const cap: { url?: string; init?: RequestInit } = {};
    const api = new HttpApi({ getToken: () => 't', fetchImpl: fakeFetch(200, { items: [], next_cursor: null }, cap) });
    await api.receipts({ limit: 25, tool: '', result: 'ok' });
    expect(cap.url).toBe('/admin/api/receipts?limit=25&result=ok');
  });

  it('maps {error, message} bodies into ApiError and calls onUnauthorized on 401', async () => {
    const onUnauthorized = vi.fn();
    const api = new HttpApi({ getToken: () => 't', onUnauthorized, fetchImpl: fakeFetch(401, { error: 'unauthorized', message: 'bad token' }) });
    const err = await api.overview().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(401);
    expect((err as ApiError).code).toBe('unauthorized');
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });

  it('flags 412 as stale', async () => {
    const api = new HttpApi({ getToken: () => 't', fetchImpl: fakeFetch(412, { error: 'precondition_failed', message: 'stale' }) });
    const err = (await api.rollback('x', 'c', 'old').catch((e: unknown) => e)) as ApiError;
    expect(err.isStale).toBe(true);
    expect(describeError(err)).toMatch(/바뀌었습니다/);
  });

  it('reports network failures as status 0', async () => {
    const failing = vi.fn(async () => {
      throw new TypeError('Failed to fetch');
    }) as unknown as typeof fetch;
    const api = new HttpApi({ getToken: () => 't', fetchImpl: failing });
    const err = (await api.agents().catch((e: unknown) => e)) as ApiError;
    expect(err.status).toBe(0);
    expect(describeError(err)).toMatch(/연결할 수 없습니다/);
  });

  it('accepts bare arrays or envelopes for lists', async () => {
    const api = new HttpApi({ getToken: () => 't', fetchImpl: fakeFetch(200, { directories: [{ url: 'u' }] }) });
    await expect(api.directories()).resolves.toEqual([{ url: 'u' }]);
    expect(asList([1, 2])).toEqual([1, 2]);
    expect(() => asList({ nothing: true })).toThrow(ApiError);
  });
});

describe('security downgrade confirmation (A4)', () => {
  it('sends confirm_security_downgrade only when confirmed, on apply and rollback', async () => {
    const cap: { url?: string; init?: RequestInit } = {};
    const api = new HttpApi({ getToken: () => 't', fetchImpl: fakeFetch(200, { version_sha: 'n' }, cap) });
    await api.applyConfig({ authorization: { require_dpop: false } }, '사유', 'abc', { confirmSecurityDowngrade: true });
    expect(JSON.parse(String(cap.init?.body))).toEqual({ config: { authorization: { require_dpop: false } }, comment: '사유', confirm_security_downgrade: true });
    await api.applyConfig({}, '사유', 'abc', { confirmSecurityDowngrade: false });
    expect(JSON.parse(String(cap.init?.body))).not.toHaveProperty('confirm_security_downgrade');
    await api.rollback('s1', '되돌림', 'abc', { confirmSecurityDowngrade: true });
    expect(cap.url).toBe('/admin/api/config/rollback');
    expect(JSON.parse(String(cap.init?.body))).toEqual({ sha: 's1', comment: '되돌림', confirm_security_downgrade: true });
  });

  it('exposes the 409 confirm-required warning list', async () => {
    const body = { error: 'agentgw_config_confirm_required', message: 'confirm', security_warnings: [{ path: 'authorization.require_dpop', message: 'disabled' }, 'plain text'] };
    const api = new HttpApi({ getToken: () => 't', fetchImpl: fakeFetch(409, body) });
    const err = await api.applyConfig({}, 'x', 'abc').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    const e = err as ApiError;
    expect(e.isConfirmRequired).toBe(true);
    expect(e.securityWarnings).toEqual([{ path: 'authorization.require_dpop', message: 'disabled', code: undefined }, { message: 'plain text' }]);
    expect(describeError(e)).toMatch(/보안 수준/);
    expect(new ApiError(409, 'agentgw_config_read_only', 'ro').isConfirmRequired).toBe(false);
  });

  it('normalizes validate results with security_warnings', async () => {
    const api = new HttpApi({ getToken: () => 't', fetchImpl: fakeFetch(200, { ok: true, errors: [], diff: '', warnings: [], security_warnings: ['new allowed directory'] }) });
    const r = await api.validateConfig({});
    expect(r.security_warnings).toEqual([{ message: 'new allowed directory' }]);
  });
});
