/**
 * In-memory mock of the admin API, shaped like the real plugin
 * (plugins/agentgw-admin/src/agentgw_admin + agentgw.observability.queries).
 * Used for `pnpm dev:mock` and tests. Data is synthetic (restaurant demo).
 * Stateful: apply/rollback write history + audit rows and honour If-Match.
 */
import { ApiError } from './client';
import { normalizeOverview } from './normalize';
import type {
  AdminApi,
  AdminEvent,
  AgentInfo,
  ApplyResult,
  AuditRow,
  AuditVerifyResult,
  ConfigSnapshot,
  ConfigVersion,
  ConfigVersionDetail,
  DirectoryStatus,
  EventQuery,
  FieldError,
  JsonObject,
  JsonSchema,
  JsonValue,
  Overview,
  Page,
  ReceiptDetail,
  ReceiptQuery,
  ReceiptSummary,
  ReceiptVerifyRequest,
  ReceiptVerifyResult,
  Role,
  Session,
  TimeseriesMetric,
  TimeseriesPoint,
  TimeWindow,
  UsageQuery,
  UsageRow,
  ValidateResult,
  WriteOptions,
} from './types';
import { lineDiff } from '../lib/diff';
import { getIn, isObject, setIn, stableStringify } from '../lib/paths';
import { confirmRequired, securityDowngrades } from './mockSecurity';

export { securityDowngrades } from './mockSecurity';

/** Same top-level sections as agentgw.config_edit.EDITABLE_SECTIONS */
export const MOCK_EDITABLE_SECTIONS = [
  'service',
  'tools',
  'scopes',
  'methods',
  'authorization',
  'idempotency',
  'limits',
  'directory',
  'metering',
  'agents',
];

const RESTART_ONLY = [
  'public_base_url',
  'mcp_path',
  'upstream',
  'state',
  'receipts',
  'authorization (issuer, keys, CIBA endpoints, client auth)',
  'signature',
  'metering.db_path',
  'plugins',
  'observability',
  'config_history',
  'dev',
];

const AGENT_DIR = 'http://127.0.0.1:9100/.well-known/http-message-signatures-directory';

export function mockConfig(): JsonObject {
  return {
    public_base_url: 'http://127.0.0.1:8000',
    mcp_path: '/mcp',
    service: { name: '예시레스토랑', operator: 'restaurant.example', terms: 'https://restaurant.example/aci-terms' },
    upstream: { type: 'rest', base_url: 'http://127.0.0.1:9000', timeout_s: 10, max_response_bytes: 1048576 },
    authorization: {
      authorization_servers: ['https://dev-as.restaurant.example'],
      issuer: 'https://dev-as.restaurant.example',
      jwks_file: 'keys/as-public.jwks.json',
      algs: ['EdDSA', 'ES256'],
      require_dpop: true,
      dpop_max_age_s: 60,
      leeway_s: 30,
      rar_usage_ttl_s: 2592000,
      ciba: {
        endpoint: 'http://127.0.0.1:9200/bc-authorize',
        token_endpoint: 'http://127.0.0.1:9200/token',
        client_id: 'agentgw-dev',
        client_auth: 'none',
        client_secret_env: '***',
        poll_interval_s: 1,
        timeout_s: 30,
        max_per_minute: 5,
      },
      scopes: {
        'aci:read': { risk: 'low', consent: null, step_up: null },
        'aci:reserve': { risk: 'medium', consent: 'per-session', step_up: null },
        'aci:purchase': { risk: 'high', consent: 'per-transaction', step_up: 'ciba' },
        'aci:cancel': { risk: 'medium', consent: 'per-transaction', step_up: null },
      },
    },
    agents: {
      registered_only: true,
      allowed_directories: [
        AGENT_DIR,
        'http://127.0.0.1:9100/unsigned/.well-known/http-message-signatures-directory',
        'http://127.0.0.1:9100/foreign/.well-known/http-message-signatures-directory',
      ],
    },
    directory: { require_signed_response: true, max_signature_validity_s: 86400 },
    signature: { max_age_s: 60, require_nonce: true },
    limits: { rpm_per_agent: 600, rpm_per_user: 30, max_body_bytes: 1048576 },
    metering: {
      db_path: 'var/agentgw.db',
      price_krw: { 'aci:read': 0, 'aci:reserve': 50, 'aci:purchase': 50, 'aci:cancel': 0 },
      billable_http_status: [400, 404, 409, 422],
    },
    receipts: { signing_key_file: '***', retention_days: 1825 },
    idempotency: { ttl_s: 86400, denied_ttl_s: 600, max_keys_per_user: 1000 },
    state: { backend: 'memory', redis_url: null, key_prefix: 'aci:' },
    tools: {
      'reservation.search': {
        scope: 'aci:read',
        description: 'Find available reservation slots for a date and party size.',
        title: '예약 가능 시간 조회',
        input_schema: {
          type: 'object',
          properties: {
            date: { type: 'string', description: 'YYYY-MM-DD' },
            party_size: { type: 'integer', minimum: 1 },
          },
          required: ['date'],
          additionalProperties: false,
        },
        mutating: false,
        amount: null,
        result: null,
        rest: { method: 'GET', path: '/reservations/availability' },
        action: null,
        approval_message: null,
      },
      'reservation.create': {
        scope: 'aci:purchase',
        description: 'Create a reservation and pay the deposit.',
        title: '예약 생성 (예약금 결제)',
        input_schema: {
          type: 'object',
          properties: {
            date: { type: 'string' },
            time: { type: 'string', description: 'HH:MM' },
            party_size: { type: 'integer', minimum: 1 },
            name: { type: 'string' },
            deposit: { type: 'integer', minimum: 0, description: 'KRW' },
          },
          required: ['date', 'time', 'party_size', 'name', 'deposit'],
          additionalProperties: false,
        },
        mutating: true,
        amount: { value: '/deposit', currency_const: 'KRW', currency: null },
        result: '/status',
        rest: { method: 'POST', path: '/reservations' },
        action: 'pay_deposit',
        approval_message: '{service} {date} {time} {party_size}명, 예약금 {deposit:,}원 결제',
      },
      'reservation.cancel': {
        scope: 'aci:cancel',
        description: 'Cancel a reservation by id.',
        title: '예약 취소',
        input_schema: {
          type: 'object',
          properties: { reservation_id: { type: 'string' } },
          required: ['reservation_id'],
          additionalProperties: false,
        },
        mutating: true,
        amount: null,
        result: '/status',
        rest: { method: 'DELETE', path: '/reservations/{reservation_id}' },
        action: null,
        approval_message: null,
      },
    },
    methods: {},
    dev: { allow_insecure_http: true, allow_private_ips: true, allow_memory_multiworker: false },
    plugins: { admin: { bind: '127.0.0.1:9101', tokens: '***', config_history_dir: 'var/config-history' } },
  };
}

/** The edit view (`editable` of GET /config) derived from a full config. */
export function editView(cfg: JsonObject): JsonObject {
  const g = (...p: string[]) => getIn(cfg, p) ?? null;
  return {
    service: g('service'),
    tools: g('tools'),
    scopes: g('authorization', 'scopes'),
    methods: g('methods'),
    authorization: {
      require_dpop: g('authorization', 'require_dpop'),
      rar_usage_ttl_s: g('authorization', 'rar_usage_ttl_s'),
      ciba: {
        max_per_minute: g('authorization', 'ciba', 'max_per_minute'),
        poll_interval_s: g('authorization', 'ciba', 'poll_interval_s'),
        timeout_s: g('authorization', 'ciba', 'timeout_s'),
      },
    },
    idempotency: g('idempotency'),
    limits: g('limits'),
    directory: g('directory'),
    metering: { billable_http_status: g('metering', 'billable_http_status') },
    agents: { allowed_directories: g('agents', 'allowed_directories') },
  };
}

function deepMerge(base: JsonValue | undefined, patch: JsonValue): JsonValue {
  if (!isObject(base) || !isObject(patch)) return patch;
  const out: JsonObject = { ...base };
  for (const [k, v] of Object.entries(patch)) out[k] = deepMerge(base[k], v);
  return out;
}

/** Merge an edit view into the full config (what ConfigManager.merge_edit does). */
export function mergeEdit(cfg: JsonObject, edit: JsonObject): JsonObject {
  let next: JsonValue = cfg;
  for (const [k, v] of Object.entries(edit)) {
    if (v === null || !MOCK_EDITABLE_SECTIONS.includes(k)) continue;
    if (k === 'scopes') next = setIn(next, ['authorization', 'scopes'], v);
    else if (k === 'authorization' || k === 'metering' || k === 'agents') next = setIn(next, [k], deepMerge(getIn(next, [k]), v));
    else next = setIn(next, [k], v);
  }
  return next as JsonObject;
}

const opt = (s: JsonSchema): JsonSchema => ({ anyOf: [s, { type: 'null' }], default: null });

/** Mirrors the shape of agentgw.config_edit.editable_schema() (pydantic). */
export function mockSchema(): JsonSchema {
  const posInt: JsonSchema = { type: 'integer', exclusiveMinimum: 0 };
  return {
    title: 'EditableConfig',
    type: 'object',
    additionalProperties: false,
    $defs: {
      AgentsEdit: { type: 'object', title: 'AgentsEdit', additionalProperties: false, properties: { allowed_directories: { ...opt({ type: 'array', items: { type: 'string' } }), title: 'Allowed Directories' } } },
      AmountConfig: {
        type: 'object',
        title: 'AmountConfig',
        additionalProperties: false,
        properties: { value: { type: 'string', title: 'Value' }, currency_const: opt({ type: 'string' }), currency: opt({ type: 'string' }) },
        required: ['value'],
      },
      AuthorizationEdit: {
        type: 'object',
        title: 'AuthorizationEdit',
        additionalProperties: false,
        properties: {
          require_dpop: { ...opt({ type: 'boolean' }), title: 'Require Dpop' },
          rar_usage_ttl_s: { ...opt(posInt), title: 'Rar Usage Ttl S' },
          ciba: opt({ $ref: '#/$defs/CibaEdit' }),
        },
      },
      CibaEdit: {
        type: 'object',
        title: 'CibaEdit',
        additionalProperties: false,
        properties: {
          max_per_minute: { ...opt(posInt), title: 'Max Per Minute' },
          poll_interval_s: { ...opt({ type: 'number', exclusiveMinimum: 0 }), title: 'Poll Interval S' },
          timeout_s: { ...opt({ type: 'number', exclusiveMinimum: 0 }), title: 'Timeout S' },
        },
      },
      DirectoryConfig: {
        type: 'object',
        title: 'DirectoryConfig',
        properties: {
          require_signed_response: { type: 'boolean', default: true, title: 'Require Signed Response' },
          max_signature_validity_s: { ...posInt, default: 86400, title: 'Max Signature Validity S' },
        },
      },
      IdempotencyConfig: {
        type: 'object',
        title: 'IdempotencyConfig',
        properties: {
          ttl_s: { ...posInt, default: 86400, title: 'Ttl S' },
          denied_ttl_s: { ...posInt, default: 600, title: 'Denied Ttl S' },
          max_keys_per_user: { ...posInt, default: 1000, title: 'Max Keys Per User' },
        },
      },
      LimitsConfig: {
        type: 'object',
        title: 'LimitsConfig',
        properties: {
          rpm_per_agent: { ...posInt, default: 600, title: 'Rpm Per Agent' },
          rpm_per_user: { ...posInt, default: 30, title: 'Rpm Per User' },
          max_body_bytes: { ...posInt, default: 1048576, title: 'Max Body Bytes' },
        },
      },
      MeteringEdit: { type: 'object', title: 'MeteringEdit', additionalProperties: false, properties: { billable_http_status: { ...opt({ type: 'array', items: { type: 'integer' } }), title: 'Billable Http Status' } } },
      RestBinding: {
        type: 'object',
        title: 'RestBinding',
        properties: { method: { type: 'string', title: 'Method' }, path: { type: 'string', title: 'Path' } },
        required: ['method', 'path'],
      },
      ScopeInfo: {
        type: 'object',
        title: 'ScopeInfo',
        additionalProperties: true,
        properties: {
          risk: { enum: ['low', 'medium', 'high'], type: 'string', title: 'Risk' },
          consent: opt({ type: 'string' }),
          step_up: opt({ type: 'string' }),
        },
        required: ['risk'],
      },
      ServiceConfig: {
        type: 'object',
        title: 'ServiceConfig',
        properties: { name: { type: 'string', title: 'Name' }, operator: { type: 'string', title: 'Operator' }, terms: opt({ type: 'string' }) },
        required: ['name', 'operator'],
      },
      ToolConfig: {
        type: 'object',
        title: 'ToolConfig',
        additionalProperties: false,
        properties: {
          scope: { type: 'string', title: 'Scope' },
          description: { type: 'string', default: '', title: 'Description' },
          title: opt({ type: 'string' }),
          input_schema: { type: 'object', additionalProperties: true, title: 'Input Schema' },
          mutating: { type: 'boolean', default: false, title: 'Mutating' },
          amount: opt({ $ref: '#/$defs/AmountConfig' }),
          result: opt({ type: 'string' }),
          rest: opt({ $ref: '#/$defs/RestBinding' }),
          action: opt({ type: 'string' }),
          approval_message: opt({ type: 'string' }),
        },
        required: ['scope'],
      },
    },
    properties: {
      service: opt({ $ref: '#/$defs/ServiceConfig' }),
      tools: { ...opt({ type: 'object', additionalProperties: { $ref: '#/$defs/ToolConfig' } }), title: 'Tools' },
      scopes: { ...opt({ type: 'object', additionalProperties: { $ref: '#/$defs/ScopeInfo' } }), title: 'Scopes' },
      methods: { ...opt({ type: 'object', additionalProperties: { type: 'string' } }), title: 'Methods' },
      authorization: opt({ $ref: '#/$defs/AuthorizationEdit' }),
      idempotency: opt({ $ref: '#/$defs/IdempotencyConfig' }),
      limits: opt({ $ref: '#/$defs/LimitsConfig' }),
      directory: opt({ $ref: '#/$defs/DirectoryConfig' }),
      metering: opt({ $ref: '#/$defs/MeteringEdit' }),
      agents: opt({ $ref: '#/$defs/AgentsEdit' }),
    },
  };
}

/* ---------- helpers ---------- */

const NOW = () => Math.floor(Date.now() / 1000);

function fakeSha(seed: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < seed.length; i++) {
    h1 = Math.imul(h1 ^ seed.charCodeAt(i), 16777619) >>> 0;
    h2 = Math.imul(h2 + seed.charCodeAt(i), 2246822519) >>> 0;
  }
  const hex = (n: number) => n.toString(16).padStart(8, '0');
  return `${hex(h1)}${hex(h2)}${hex(h1 ^ h2)}${hex((h1 * 31) >>> 0)}${hex((h2 * 17) >>> 0)}${hex(h1 + 7)}${hex(h2 + 13)}${hex(h1 ^ 0x5a5a)}`;
}

/** Deterministic pseudo-random in [0,1) */
function rand(seed: number): number {
  const x = Math.sin(seed * 12.9898) * 43758.5453;
  return x - Math.floor(x);
}

function unifiedDiff(before: JsonObject, after: JsonObject): string {
  const lines = lineDiff(stableStringify(before), stableStringify(after));
  if (!lines.some((l) => l.kind !== 'same')) return '';
  const body = lines
    .filter((l, i, arr) => {
      if (l.kind !== 'same') return true;
      for (let k = Math.max(0, i - 2); k <= Math.min(arr.length - 1, i + 2); k++) if (arr[k]!.kind !== 'same') return true;
      return false;
    })
    .map((l) => `${l.kind === 'add' ? '+' : l.kind === 'del' ? '-' : ' '}${l.text}`);
  return ['--- running', '+++ proposed', '@@ editable sections @@', ...body].join('\n');
}

const TOOLS = ['reservation.search', 'reservation.create', 'reservation.cancel'];
const RESULTS = ['ok', 'ok', 'ok', 'ok', 'tool_error', 'denied'];

interface MockState {
  config: JsonObject;
  sha: string;
  loadedAt: number;
  history: ConfigVersionDetail[];
  audit: AuditRow[];
  events: AdminEvent[];
  nextEventId: number;
}

export interface MockOptions {
  role?: Role;
  latencyMs?: number;
}

export class MockApi implements AdminApi {
  private state: MockState;
  private readonly role: Role;
  private readonly latencyMs: number;
  /** test hook: whether the last successful write carried confirm_security_downgrade */
  lastConfirm = false;

  constructor(opts: MockOptions = {}) {
    this.role = opts.role ?? 'editor';
    this.latencyMs = opts.latencyMs ?? 0;
    const config = mockConfig();
    const sha = fakeSha(stableStringify(config));
    const t0 = NOW() - 3 * 86400;
    this.state = {
      config,
      sha,
      loadedAt: NOW() - 3600,
      history: [{ sha, ts: t0, author: 'bootstrap', comment: '초기 설정', config }],
      audit: [
        {
          id: 1,
          ts: t0,
          author: 'bootstrap',
          action: 'load',
          before_sha: null,
          after_sha: sha,
          comment: '초기 설정',
          prev_hash: '0'.repeat(64),
          hash: fakeSha(`audit-1-${sha}`),
        },
      ],
      events: seedEvents(),
      nextEventId: 1000,
    };
  }

  private async delay<T>(v: T): Promise<T> {
    if (this.latencyMs > 0) await new Promise((r) => setTimeout(r, this.latencyMs));
    return structuredClone(v);
  }

  private requireEditor(): void {
    if (this.role !== 'editor') throw new ApiError(403, 'forbidden', 'editor role required');
  }

  session(): Promise<Session> {
    return this.delay({ name: this.role === 'editor' ? 'platform' : 'ops-oncall', role: this.role });
  }

  overview(): Promise<Overview> {
    const head = MOCK_RECEIPTS[0]!;
    // raw server shape, normalized exactly like the HTTP client does
    return this.delay(
      normalizeOverview({
        uptime_s: 3 * 86400 + 4 * 3600 + 120,
        version: '0.2.0',
        config_sha: this.state.sha,
        req_per_s: { '1m': 2.35, '5m': 2.1, '1h': 1.87 },
        error_pct_1h: 1.6,
        latency_ms: { p50: 38, p95: 182, p99: 640 },
        top_tools: [
          { tool: 'reservation.search', calls: 5120 },
          { tool: 'reservation.create', calls: 812 },
          { tool: 'reservation.cancel', calls: 97 },
        ],
        denials_by_reason: { limit: 4, step_up_denied: 7, scope: 12, signature: 31, token: 9, dpop: 2, rate_limited: 18 },
        alarms_24h: 2,
        upstream: { ok: 6620, tool_error: 41, upstream_error: 3, unknown: 1, error_pct_5m: 0.4 },
        state: { backend: 'memory', ok: true, ping_ms: 0.0, keys: { idempotency: 57, limits: 3, rate_limit_configs: 3, nonce_configs: 1 } },
        receipt_head: { id: head.id, seq: head.seq, ts: head.ts },
      }),
    );
  }

  timeseries(metric: TimeseriesMetric, window: TimeWindow, step?: number): Promise<TimeseriesPoint[]> {
    const span = window === '1h' ? 3600 : window === '24h' ? 86400 : 7 * 86400;
    const stepS = step ?? (window === '1h' ? 60 : window === '24h' ? 300 : 3600);
    const end = Math.floor(NOW() / stepS) * stepS;
    const points: TimeseriesPoint[] = [];
    for (let t = end - span + stepS; t <= end; t += stepS) {
      const daily = 0.6 + 0.4 * Math.sin(((t % 86400) / 86400) * Math.PI * 2 - Math.PI / 2);
      const r = rand(t / stepS);
      let value: number;
      if (metric === 'requests' || metric === 'upstream_requests') value = Math.round(stepS * 2 * daily * (0.8 + 0.4 * r));
      else if (metric === 'errors' || metric === 'upstream_errors') value = Math.round(stepS * 0.03 * daily * r);
      else if (metric === 'denials') value = Math.round(stepS * 0.02 * r);
      else value = Math.round(120 + 90 * r + 60 * daily);
      points.push({ t, labels: {}, value });
    }
    return this.delay(points);
  }

  usage(q: UsageQuery): Promise<UsageRow[]> {
    const keys: Record<string, string[]> = {
      tool: TOOLS,
      agent: ['http://127.0.0.1:9100', 'https://agent.example.com', 'https://shopper.example.net'],
      result: ['ok', 'tool_error', 'upstream_error', 'denied'],
      day: Array.from({ length: 7 }, (_, i) => new Date(Date.now() - (6 - i) * 86400_000).toISOString().slice(0, 10)),
    };
    const rows = (keys[q.group_by] ?? []).map((key, i): UsageRow => {
      const calls = Math.round(400 + 3000 * rand(i + key.length));
      const billable = Math.round(calls * 0.96);
      return { key, calls, billable_calls: billable, price_krw: key === 'reservation.search' ? 0 : billable * 50 };
    });
    return this.delay(rows.slice(0, q.limit ?? rows.length));
  }

  receipts(q: ReceiptQuery): Promise<Page<ReceiptSummary>> {
    const filtered = MOCK_RECEIPTS.filter((r) => (!q.tool || r.tool === q.tool) && (!q.result || r.result === q.result));
    const start = q.cursor ? filtered.findIndex((r) => String(r.seq) === q.cursor) : 0;
    const limit = q.limit ?? 50;
    const page = filtered.slice(start < 0 ? 0 : start, (start < 0 ? 0 : start) + limit);
    const items = page.map(({ claims: _c, jws: _j, prev: _p, ...s }) => s);
    const nextRow = filtered[(start < 0 ? 0 : start) + limit];
    return this.delay({ items, next_cursor: nextRow ? String(nextRow.seq) : null });
  }

  receipt(id: string): Promise<ReceiptDetail> {
    const r = MOCK_RECEIPTS.find((x) => x.id === id);
    if (!r) return Promise.reject(new ApiError(404, 'not_found', 'unknown receipt'));
    return this.delay(this.role === 'editor' ? r : { ...r, jws: '' });
  }

  verifyReceipts(req: ReceiptVerifyRequest): Promise<ReceiptVerifyResult> {
    const ordered = [...MOCK_RECEIPTS].reverse();
    const from = req.from_id ? ordered.findIndex((r) => r.id === req.from_id) : 0;
    const to = req.to_id ? ordered.findIndex((r) => r.id === req.to_id) : ordered.length - 1;
    if (from < 0 || to < 0) {
      return this.delay({ ok: false, checked: 0, first_bad: { id: req.from_id ?? req.to_id ?? '?', reason: 'not_found' }, truncated: false });
    }
    return this.delay({ ok: true, checked: Math.max(0, to - from + 1), first_bad: null, truncated: false });
  }

  events(q: EventQuery): Promise<AdminEvent[]> {
    if (rand(NOW()) > 0.6) this.pushEvent(); // something new for polling to show
    const since = q.since_id ? Number(q.since_id) : null;
    const list = this.state.events
      .filter((e) => (!q.kind || e.kind === q.kind) && (!q.severity || e.severity === q.severity))
      .filter((e) => since === null || Number(e.id) > since)
      .slice(0, q.limit ?? 100);
    return this.delay(list);
  }

  private pushEvent(): void {
    const id = this.state.nextEventId++;
    const e: AdminEvent =
      rand(id) > 0.5
        ? { id, ts: NOW(), kind: 'denied', severity: 'warning', tool: 'reservation.create', agent: 'http://127.0.0.1:9100', user_hash: 'a3f09c41d2e7', code: 'aci_rate_limited', message: 'per-user rate limit exceeded' }
        : { id, ts: NOW(), kind: 'directory', severity: 'info', tool: null, agent: 'http://127.0.0.1:9100', user_hash: null, code: 'refreshed', message: 'directory refreshed: 1 verified key' };
    this.state = { ...this.state, events: [e, ...this.state.events].slice(0, 5000) };
  }

  agents(): Promise<AgentInfo[]> {
    return this.delay([
      { agent: 'http://127.0.0.1:9100', directory_url: AGENT_DIR, last_keyid: 'poqkLGiym_GKMxlMGBlM0Oe3OIiLbwvbXJsgiEnKr8E', key_thumbprints: ['poqkLGiym_GKMxlMGBlM0Oe3OIiLbwvbXJsgiEnKr8E'], last_seen: NOW() - 12, requests_24h: 4821, tool_calls_24h: 4790 },
      { agent: 'https://shopper.example.net', directory_url: null, last_keyid: null, key_thumbprints: [], last_seen: null, requests_24h: null, tool_calls_24h: 3 },
    ]);
  }

  directories(): Promise<DirectoryStatus[]> {
    return this.delay([
      { url: AGENT_DIR, verified_keys: ['poqkLGiym_GKMxlMGBlM0Oe3OIiLbwvbXJsgiEnKr8E'], expires_at: NOW() + 3300, stale: false, refresh_privileged: true, last_error: null, last_fetch: NOW() - 300 },
      { url: 'http://127.0.0.1:9100/unsigned/.well-known/http-message-signatures-directory', verified_keys: [], expires_at: null, stale: true, refresh_privileged: false, last_error: "unsigned: DirectoryUnavailable('unsigned_directory: directory response has no Signature-Input/Signature')", last_fetch: NOW() - 7200 },
      { url: 'http://127.0.0.1:9100/foreign/.well-known/http-message-signatures-directory', verified_keys: [], expires_at: null, stale: true, refresh_privileged: false, last_error: "unsigned: DirectoryUnavailable('unsigned_directory: no directory key has a valid signature')", last_fetch: NOW() - 7100 },
    ]);
  }

  config(): Promise<ConfigSnapshot> {
    return this.delay({
      version_sha: this.state.sha,
      loaded_at: this.state.loadedAt,
      source_path: '/home/demo/ACI/examples/restaurant/gateway.admin.yaml',
      writable: true,
      editable_sections: MOCK_EDITABLE_SECTIONS,
      restart_only: RESTART_ONLY,
      editable: editView(this.state.config),
      config: this.state.config,
    });
  }

  configSchema(): Promise<JsonSchema> {
    return this.delay(mockSchema());
  }

  private check(cfg: JsonObject): { errors: FieldError[]; warnings: string[] } {
    const errors: FieldError[] = [];
    const warnings: string[] = [];
    const scopes = getIn(cfg, ['authorization', 'scopes']);
    const scopeNames = isObject(scopes) ? Object.keys(scopes) : [];
    const tools = getIn(cfg, ['tools']);
    if (isObject(tools)) {
      for (const [name, raw] of Object.entries(tools)) {
        if (!isObject(raw)) continue;
        const scope = raw['scope'];
        if (typeof scope !== 'string' || !scopeNames.includes(scope)) {
          errors.push({ path: `tools.${name}.scope`, message: `tool '${name}': scope ${JSON.stringify(scope)} not in authorization.scopes` });
        }
        const schema = raw['input_schema'];
        if (!isObject(schema) || schema['type'] !== 'object') {
          errors.push({ path: `tools.${name}.input_schema`, message: 'input_schema must be an object schema' });
        }
        const stepUp = typeof scope === 'string' && isObject(scopes) && isObject(scopes[scope]) ? scopes[scope]['step_up'] : null;
        if ((raw['amount'] || stepUp) && raw['mutating'] !== true) {
          errors.push({ path: `tools.${name}.mutating`, message: 'amount / step-up scope requires mutating: true' });
        }
        if (!raw['rest']) errors.push({ path: `tools.${name}.rest`, message: "'rest' binding required in rest upstream mode" });
      }
    }
    const dirs = getIn(cfg, ['agents', 'allowed_directories']);
    const allowPrivate = getIn(cfg, ['dev', 'allow_private_ips']) === true;
    if (Array.isArray(dirs)) {
      dirs.forEach((d, i) => {
        if (typeof d !== 'string' || (!d.startsWith('https://') && !allowPrivate)) {
          errors.push({ path: `agents.allowed_directories.${i}`, message: 'directory URL must be https' });
        }
      });
    }
    if (getIn(cfg, ['authorization', 'require_dpop']) === false) warnings.push('require_dpop disabled: mutating tools accept plain Bearer tokens');
    return { errors, warnings };
  }

  validateConfig(config: JsonObject): Promise<ValidateResult> {
    try {
      this.requireEditor();
    } catch (e) {
      return Promise.reject(e);
    }
    const merged = mergeEdit(this.state.config, config);
    const { errors, warnings } = this.check(merged);
    const diff = unifiedDiff(editView(this.state.config), editView(merged));
    const security_warnings = securityDowngrades(this.state.config, merged);
    return this.delay({ ok: errors.length === 0, errors, diff, warnings, security_warnings });
  }

  private commit(next: JsonObject, comment: string, action: string, author: string, ack: string[] = []): ApplyResult {
    const sha = fakeSha(`${stableStringify(next)}${Date.now()}${Math.random()}`);
    const ts = NOW();
    const last = this.state.audit[0]!;
    const row: AuditRow = {
      id: Number(last.id) + 1,
      ts,
      author,
      action,
      before_sha: this.state.sha,
      after_sha: sha,
      comment,
      prev_hash: last.hash,
      hash: fakeSha(`${last.hash}${sha}${comment}`),
      security_ack: ack.length > 0 ? JSON.stringify(ack) : null,
    };
    const ev: AdminEvent = { id: this.state.nextEventId, ts, kind: 'config_change', severity: 'info', code: action, message: `config ${action} by ${author}: ${comment}` };
    this.state = {
      ...this.state,
      config: next,
      sha,
      loadedAt: ts,
      history: [{ sha, ts, author, comment, config: next }, ...this.state.history].slice(0, 50),
      audit: [row, ...this.state.audit],
      events: [ev, ...this.state.events],
      nextEventId: this.state.nextEventId + 1,
    };
    return { version_sha: sha };
  }

  async applyConfig(config: JsonObject, comment: string, ifMatch: string, opts: WriteOptions = {}): Promise<ApplyResult> {
    this.requireEditor();
    if (ifMatch.replace(/"/g, '') !== this.state.sha) throw new ApiError(412, 'agentgw_config_stale', 'config changed since it was loaded');
    const merged = mergeEdit(this.state.config, config);
    const { errors } = this.check(merged);
    if (errors.length > 0) throw new ApiError(422, 'agentgw_config_invalid', errors.map((e) => e.message).join('; '), { errors });
    const downgrades = securityDowngrades(this.state.config, merged);
    if (downgrades.length > 0 && !opts.confirmSecurityDowngrade) throw confirmRequired(downgrades);
    this.lastConfirm = opts.confirmSecurityDowngrade === true;
    return this.delay(this.commit(merged, comment, 'apply', 'platform', downgrades.map((w) => w.message)));
  }

  history(): Promise<ConfigVersion[]> {
    return this.delay(this.state.history.map(({ sha, ts, author, comment }) => ({ sha, ts: ts ?? 0, author: author ?? '', comment: comment ?? '' })));
  }

  historyVersion(sha: string): Promise<ConfigVersionDetail> {
    const v = this.state.history.find((h) => h.sha === sha);
    if (!v) return Promise.reject(new ApiError(404, 'agentgw_config_unknown_version', 'unknown config version'));
    return this.delay({ sha: v.sha, config: v.config });
  }

  async rollback(sha: string, comment: string, ifMatch: string, opts: WriteOptions = {}): Promise<ApplyResult> {
    this.requireEditor();
    if (ifMatch.replace(/"/g, '') !== this.state.sha) throw new ApiError(412, 'agentgw_config_stale', 'config changed since it was loaded');
    const v = this.state.history.find((h) => h.sha === sha);
    if (!v) throw new ApiError(404, 'agentgw_config_unknown_version', 'unknown config version');
    const downgrades = securityDowngrades(this.state.config, v.config);
    if (downgrades.length > 0 && !opts.confirmSecurityDowngrade) throw confirmRequired(downgrades);
    this.lastConfirm = opts.confirmSecurityDowngrade === true;
    return this.delay(this.commit(v.config, comment, 'rollback', 'platform', downgrades.map((w) => w.message)));
  }

  audit(cursor?: string): Promise<Page<AuditRow>> {
    const start = cursor ? Number(cursor) : 0;
    const items = this.state.audit.slice(start, start + 50);
    return this.delay({ items, next_cursor: start + 50 < this.state.audit.length ? String(start + 50) : null });
  }

  verifyAudit(): Promise<AuditVerifyResult> {
    const head = this.state.audit[0];
    return this.delay({ ok: true, checked: this.state.audit.length, first_bad: null, head: head ? { id: head.id, hash: head.hash } : null });
  }

  /** test helper: simulate someone else changing the config */
  bumpVersionForTest(): void {
    this.commit(this.state.config, 'external change', 'apply', 'someone-else');
  }
}

function seedEvents(): AdminEvent[] {
  const t = NOW();
  const ev = (id: number, ago: number, kind: string, severity: string, code: string, message: string, extra: Partial<AdminEvent> = {}): AdminEvent => ({
    id,
    ts: t - ago,
    kind,
    severity,
    code,
    message,
    tool: null,
    agent: null,
    user_hash: null,
    ...extra,
  });
  return [
    ev(20, 40, 'denied', 'warning', 'aci_signature_invalid', 'signature: unknown keyid', { agent: 'http://127.0.0.1:9100/foreign' }),
    ev(19, 95, 'ciba', 'info', 'approved', 'step-up approved', { tool: 'reservation.create', user_hash: 'a3f09c41d2e7' }),
    ev(18, 300, 'denied', 'warning', 'aci_limit_exceeded', 'RAR limit exceeded: amount 90000 > max 50000', { tool: 'reservation.create', user_hash: 'a3f09c41d2e7' }),
    ev(17, 1200, 'alarm', 'critical', 'receipt_failed', 'ALARM receipt signing failed; response flagged aci/receipt_status=failed', { tool: 'reservation.create' }),
    ev(16, 2400, 'upstream_unknown', 'error', 'upstream_outcome_unknown', 'upstream timed out after send; outcome unknown (not retried)', { tool: 'reservation.create', user_hash: '5be17d0c9a44' }),
    ev(15, 3600, 'directory', 'warning', 'unsigned', 'directory response is not signed: <script>alert(1)</script>', { agent: 'http://127.0.0.1:9100/unsigned' }),
    ev(14, 7200, 'config_change', 'info', 'apply', 'config apply by platform: 초기 설정'),
    ev(13, 30000, 'alarm', 'error', 'state_error', 'ALARM state store error: timeout'),
  ];
}

function mockReceipts(): ReceiptDetail[] {
  const out: ReceiptDetail[] = [];
  let prev: string | null = null;
  const base = NOW() - 60 * 60;
  for (let i = 0; i < 60; i++) {
    const tool = TOOLS[i % 3]!;
    const result = RESULTS[i % RESULTS.length]!;
    const seq = i + 1;
    const id = `rcpt_${String(1000 + i)}`;
    const ts = base + i * 55;
    const price = tool === 'reservation.create' && result === 'ok' ? 50 : 0;
    const claims: Record<string, unknown> = {
      iss: 'http://127.0.0.1:8000',
      jti: id,
      iat: ts,
      tool,
      result,
      agent: 'http://127.0.0.1:9100',
      user_hash: 'a3f09c41d2e7',
      scope: tool === 'reservation.search' ? 'aci:read' : tool === 'reservation.create' ? 'aci:purchase' : 'aci:cancel',
      prev,
    };
    const jws = `eyJhbGciOiJFZERTQSIsInR5cCI6ImFjaS1yZWNlaXB0K2p3dCJ9.${btoa(JSON.stringify({ jti: id })).replace(/=+$/, '')}.${fakeSha(id).slice(0, 43)}`;
    out.push({ id, seq, ts, tool, result, agent: 'http://127.0.0.1:9100', user_hash: 'a3f09c41d2e7', price_krw: price, prev, claims, jws });
    prev = fakeSha(jws).slice(0, 43);
  }
  return out.reverse(); // newest first
}

const MOCK_RECEIPTS = mockReceipts();
