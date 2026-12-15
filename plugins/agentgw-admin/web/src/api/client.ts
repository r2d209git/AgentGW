import { normalizeOverview, normalizeReceiptDetail, normalizeSecurityWarnings, normalizeValidateResult } from './normalize';
import type {
  AdminApi,
  AuditVerifyResult,
  FieldError,
  SecurityWarning,
  WriteOptions,
  AdminEvent,
  AgentInfo,
  ApplyResult,
  AuditRow,
  ConfigSnapshot,
  ConfigVersion,
  ConfigVersionDetail,
  DirectoryStatus,
  EventQuery,
  JsonObject,
  JsonSchema,
  Overview,
  Page,
  ReceiptDetail,
  ReceiptQuery,
  ReceiptSummary,
  ReceiptVerifyRequest,
  ReceiptVerifyResult,
  Session,
  TimeseriesMetric,
  TimeseriesPoint,
  TimeWindow,
  UsageQuery,
  UsageRow,
  ValidateResult,
} from './types';

export const API_BASE = '/admin/api';
const REQUEST_TIMEOUT_MS = 15_000;

/** Error raised for any non-2xx response or network failure. `status` 0 = network. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  /** parsed error body (e.g. 422 carries {errors, diff, warnings}); data only, never rendered as HTML */
  readonly body: unknown;

  constructor(status: number, code: string, message: string, body: unknown = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.body = body;
  }

  /** Field errors from a 422 agentgw_config_invalid body. */
  get fieldErrors(): FieldError[] {
    const b = this.body;
    if (!isRecord(b) || !Array.isArray(b['errors'])) return [];
    return b['errors']
      .filter(isRecord)
      .map((e) => ({ path: typeof e['path'] === 'string' ? e['path'] : '', message: typeof e['message'] === 'string' ? e['message'] : String(e['message'] ?? '') }));
  }

  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  get isStale(): boolean {
    return this.status === 412;
  }

  /** 409 agentgw_config_confirm_required: the change lowers security and needs explicit confirmation (A4). */
  get isConfirmRequired(): boolean {
    return this.status === 409 && this.code === 'agentgw_config_confirm_required';
  }

  /** The downgrade list carried by a confirm-required (or 422) body. */
  get securityWarnings(): SecurityWarning[] {
    const b = this.body;
    if (!isRecord(b)) return [];
    return normalizeSecurityWarnings(b['security_warnings'] ?? (this.isConfirmRequired ? b['warnings'] : undefined));
  }
}

/** Only send the flag when the user confirmed: the server treats its presence as consent. */
function confirmField(opts: WriteOptions): { confirm_security_downgrade?: true } {
  return opts.confirmSecurityDowngrade ? { confirm_security_downgrade: true } : {};
}

/** Korean, user-facing description of an error. Server text is shown as plain text only. */
export function describeError(err: unknown): string {
  if (err instanceof ApiError) {
    switch (err.status) {
      case 0:
        return `서버에 연결할 수 없습니다. (${err.message})`;
      case 401:
        return '인증이 필요합니다. 토큰을 다시 입력하세요.';
      case 403:
        return '이 작업을 할 권한이 없습니다. (editor 역할 필요)';
      case 412:
        return '설정이 그 사이에 바뀌었습니다. 새로 불러온 뒤 다시 시도하세요.';
      case 409:
        if (err.isConfirmRequired) return '보안 수준을 낮추는 변경입니다. 경고를 확인한 뒤 다시 적용하세요.';
        if (err.code === 'agentgw_config_read_only') return '설정 파일 경로가 없어 저장할 수 없습니다.';
        return `${err.message} (HTTP 409${err.code ? `, ${err.code}` : ''})`;
      case 429:
        return '인증 실패가 많아 이 주소가 잠시 차단되었습니다. 토큰을 확인한 뒤 잠시 후 다시 시도하세요.';
      default:
        return `${err.message} (HTTP ${err.status}${err.code ? `, ${err.code}` : ''})`;
    }
  }
  if (err instanceof Error) return err.message;
  return '알 수 없는 오류가 발생했습니다.';
}

type Query = Record<string, string | number | undefined | null>;

function buildQuery(q: Query): string {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v !== undefined && v !== null && v !== '') params.set(k, String(v));
  }
  const s = params.toString();
  return s ? `?${s}` : '';
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Accepts either a bare array or an envelope `{items: [...]}` (or a named key). */
export function asList<T>(body: unknown, key?: string): T[] {
  if (Array.isArray(body)) return body as T[];
  if (isRecord(body)) {
    const candidates = [key, 'items', 'rows', 'data', 'points'].filter(Boolean) as string[];
    for (const c of candidates) {
      const v = body[c];
      if (Array.isArray(v)) return v as T[];
    }
  }
  throw new ApiError(200, 'bad_response', '서버 응답 형식이 예상과 다릅니다.');
}

export function asPage<T>(body: unknown): Page<T> {
  const items = asList<T>(body);
  const next = isRecord(body) ? body['next_cursor'] : null;
  const cursor = typeof next === 'number' ? String(next) : next;
  return { items, next_cursor: typeof cursor === 'string' && cursor !== '' ? cursor : null };
}

export interface HttpApiOptions {
  getToken: () => string | null;
  onUnauthorized?: () => void;
  fetchImpl?: typeof fetch;
  base?: string;
}

export class HttpApi implements AdminApi {
  private readonly opts: HttpApiOptions;

  constructor(opts: HttpApiOptions) {
    this.opts = opts;
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
  ): Promise<T> {
    const token = this.opts.getToken();
    const h: Record<string, string> = { Accept: 'application/json', ...headers };
    if (token) h['Authorization'] = `Bearer ${token}`;
    if (body !== undefined) h['Content-Type'] = 'application/json';

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    let res: Response;
    try {
      const doFetch = this.opts.fetchImpl ?? fetch;
      res = await doFetch(`${this.opts.base ?? API_BASE}${path}`, {
        method,
        headers: h,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: 'omit',
        cache: 'no-store',
        signal: controller.signal,
      });
    } catch (e) {
      const msg = e instanceof Error && e.name === 'AbortError' ? '요청 시간 초과' : '네트워크 오류';
      throw new ApiError(0, 'network', msg);
    } finally {
      clearTimeout(timer);
    }

    const text = await res.text();
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        if (res.ok) throw new ApiError(res.status, 'bad_json', '서버 응답이 JSON이 아닙니다.');
      }
    }

    if (!res.ok) {
      if (res.status === 401) this.opts.onUnauthorized?.();
      const code = isRecord(parsed) && typeof parsed['error'] === 'string' ? parsed['error'] : '';
      const message =
        isRecord(parsed) && typeof parsed['message'] === 'string'
          ? parsed['message']
          : res.statusText || '요청 실패';
      throw new ApiError(res.status, code, message, parsed);
    }
    return parsed as T;
  }

  session(): Promise<Session> {
    return this.request('GET', '/session');
  }

  async overview(): Promise<Overview> {
    return normalizeOverview(await this.request<unknown>('GET', '/overview'));
  }

  async timeseries(metric: TimeseriesMetric, window: TimeWindow, step?: number): Promise<TimeseriesPoint[]> {
    const body = await this.request<unknown>('GET', `/timeseries${buildQuery({ metric, window, step })}`);
    return asList<TimeseriesPoint>(body, 'points');
  }

  async usage(q: UsageQuery): Promise<UsageRow[]> {
    const body = await this.request<unknown>('GET', `/usage${buildQuery({ ...q })}`);
    return asList<UsageRow>(body, 'rows');
  }

  async receipts(q: ReceiptQuery): Promise<Page<ReceiptSummary>> {
    const body = await this.request<unknown>('GET', `/receipts${buildQuery({ ...q })}`);
    return asPage<ReceiptSummary>(body);
  }

  async receipt(id: string): Promise<ReceiptDetail> {
    return normalizeReceiptDetail(await this.request<unknown>('GET', `/receipts/${encodeURIComponent(id)}`));
  }

  verifyReceipts(req: ReceiptVerifyRequest): Promise<ReceiptVerifyResult> {
    return this.request('POST', '/receipts/verify', req);
  }

  async events(q: EventQuery): Promise<AdminEvent[]> {
    const body = await this.request<unknown>('GET', `/events${buildQuery({ ...q })}`);
    return asList<AdminEvent>(body, 'events');
  }

  async agents(): Promise<AgentInfo[]> {
    return asList<AgentInfo>(await this.request<unknown>('GET', '/agents'), 'agents');
  }

  async directories(): Promise<DirectoryStatus[]> {
    return asList<DirectoryStatus>(await this.request<unknown>('GET', '/directories'), 'directories');
  }

  config(): Promise<ConfigSnapshot> {
    return this.request('GET', '/config');
  }

  configSchema(): Promise<JsonSchema> {
    return this.request('GET', '/config/schema');
  }

  async validateConfig(config: JsonObject): Promise<ValidateResult> {
    return normalizeValidateResult(await this.request<unknown>('POST', '/config/validate', { config }));
  }

  applyConfig(config: JsonObject, comment: string, ifMatch: string, opts: WriteOptions = {}): Promise<ApplyResult> {
    return this.request('PUT', '/config', { config, comment, ...confirmField(opts) }, { 'If-Match': ifMatch });
  }

  async history(): Promise<ConfigVersion[]> {
    return asList<ConfigVersion>(await this.request<unknown>('GET', '/config/history'), 'versions');
  }

  historyVersion(sha: string): Promise<ConfigVersionDetail> {
    return this.request('GET', `/config/history/${encodeURIComponent(sha)}`);
  }

  rollback(sha: string, comment: string, ifMatch: string, opts: WriteOptions = {}): Promise<ApplyResult> {
    return this.request('POST', '/config/rollback', { sha, comment, ...confirmField(opts) }, { 'If-Match': ifMatch });
  }

  async audit(cursor?: string): Promise<Page<AuditRow>> {
    return asPage<AuditRow>(await this.request<unknown>('GET', `/audit${buildQuery({ cursor })}`));
  }

  verifyAudit(): Promise<AuditVerifyResult> {
    return this.request('GET', '/audit/verify');
  }
}
