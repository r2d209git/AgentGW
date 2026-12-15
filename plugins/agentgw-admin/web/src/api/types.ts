/**
 * Admin API types — mirror docs/design/admin-console.md ("Admin API" table).
 * All paths are under /admin/api. Errors use {error, message}.
 *
 * Timestamps: the server may send epoch seconds (number) or ISO-8601 strings;
 * the UI formats both (see lib/format.ts), so they are typed as `Timestamp`.
 */

export type Timestamp = number | string;
export type Role = 'viewer' | 'editor';

export interface ApiErrorBody {
  error: string;
  message: string;
}

/* ---------- session ---------- */

export interface Session {
  name: string;
  role: Role;
}

/* ---------- overview ---------- */

export type HealthStatus = 'ok' | 'warn' | 'danger' | 'unknown';

export interface ToolCount {
  tool: string;
  count: number;
  error_pct?: number;
}

export interface UpstreamHealth {
  status: HealthStatus;
  type?: string;
  /** outcome -> count over the last hour (ok, tool_error, upstream_error, unknown, not_sent) */
  outcomes?: Record<string, number>;
  error_pct_5m?: number | null;
  p95_ms?: number | null;
  last_error?: string | null;
}

export interface StateHealth {
  status: HealthStatus;
  backend: string;
  ping_ms?: number | null;
  keys?: Record<string, number>;
  errors_total?: number;
  last_error?: string | null;
}

export interface ReceiptChainHead {
  id: string;
  seq?: number;
  ts: Timestamp;
  hash?: string;
  count?: number;
}

export interface Overview {
  uptime_s: number;
  version: string;
  config_sha: string;
  req_per_s: { '1m': number; '5m': number; '1h': number };
  /** percentage 0..100 over the last hour */
  error_pct: number;
  latency_ms: { p50: number | null; p95: number | null; p99: number | null };
  top_tools: ToolCount[];
  denials_by_reason: Record<string, number>;
  alarms_24h: number;
  upstream: UpstreamHealth;
  state: StateHealth;
  receipt_chain_head: ReceiptChainHead | null;
}

/* ---------- timeseries ---------- */

/** server metric names (agentgw.observability.timeseries.METRICS) */
export type TimeseriesMetric =
  | 'requests'
  | 'errors'
  | 'denials'
  | 'upstream_requests'
  | 'upstream_errors'
  | 'latency_p50'
  | 'latency_p95'
  | 'latency_p99';
export type TimeWindow = '1h' | '24h' | '7d';

export interface TimeseriesPoint {
  /** bucket start, epoch seconds or ISO string */
  t: Timestamp;
  value: number | null;
  labels?: Record<string, string>;
}

/* ---------- usage ---------- */

export type UsageGroupBy = 'tool' | 'agent' | 'result' | 'day';

export interface UsageRow {
  key: string;
  calls: number;
  billable_calls?: number;
  price_krw?: number;
}

export interface UsageQuery {
  /** epoch seconds */
  from?: number;
  /** epoch seconds */
  to?: number;
  group_by: UsageGroupBy;
  limit?: number;
}

/* ---------- receipts ---------- */

export interface ReceiptSummary {
  id: string;
  seq?: number;
  ts: Timestamp;
  tool?: string;
  result?: string;
  agent?: string;
  user_hash?: string;
  price_krw?: number | null;
  hash?: string;
}

export interface ReceiptDetail extends ReceiptSummary {
  claims: Record<string, unknown>;
  jws: string;
  prev?: string | null;
}

export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

export interface ReceiptQuery {
  cursor?: string;
  limit?: number;
  tool?: string;
  result?: string;
}

export interface ReceiptVerifyRequest {
  from_id?: string;
  to_id?: string;
}

export interface ReceiptVerifyResult {
  ok: boolean;
  checked: number;
  first_bad?: { id: string | number; reason: string } | null;
  /** true when the server stopped at its row cap before the end of the range */
  truncated?: boolean;
}

/* ---------- events ---------- */

export type EventKind =
  | 'alarm'
  | 'denied'
  | 'config_change'
  | 'directory'
  | 'ciba'
  | 'upstream_unknown';

export type Severity = 'info' | 'warning' | 'error' | 'critical';

export interface AdminEvent {
  id: number | string;
  ts: Timestamp;
  kind: EventKind | string;
  severity: Severity | string;
  tool?: string | null;
  agent?: string | null;
  user_hash?: string | null;
  code: string;
  message: string;
}

export interface EventQuery {
  since_id?: string;
  kind?: string;
  severity?: string;
  limit?: number;
}

/* ---------- agents & directories ---------- */

export interface AgentInfo {
  agent: string;
  directory_url?: string | null;
  key_thumbprints: string[];
  last_keyid?: string | null;
  last_seen?: Timestamp | null;
  /** signed requests seen in the last 24h (null when only known from the usage table) */
  requests_24h: number | null;
  tool_calls_24h?: number;
}

export interface DirectoryStatus {
  url: string;
  /** verified key thumbprints (or a count, if the server only reports how many) */
  verified_keys: string[] | number;
  expires_at?: Timestamp | null;
  stale: boolean | null;
  refresh_privileged?: boolean;
  last_error?: string | null;
  last_fetch?: Timestamp | null;
}

/* ---------- config ---------- */

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

export type JsonObject = { [key: string]: JsonValue };

export interface ConfigSnapshot {
  version_sha: string;
  loaded_at: Timestamp;
  source_path: string;
  /** top-level keys of the edit model (`editable`), e.g. "tools", "scopes", "authorization" */
  editable_sections: string[];
  /** full running config, secrets redacted as "***" */
  config: JsonObject;
  /** the edit view: exactly what validate / PUT accept (redacted) */
  editable?: JsonObject;
  /** false when the config has no file to write to */
  writable?: boolean;
  /** human-readable list of restart-only settings */
  restart_only?: string[];
}

/** JSON Schema (draft 2020-12 subset as produced by pydantic) */
export interface JsonSchema {
  type?: string | string[];
  title?: string;
  description?: string;
  properties?: Record<string, JsonSchema>;
  additionalProperties?: boolean | JsonSchema;
  items?: JsonSchema;
  prefixItems?: JsonSchema[];
  required?: string[];
  enum?: JsonValue[];
  const?: JsonValue;
  default?: JsonValue;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  anyOf?: JsonSchema[];
  oneOf?: JsonSchema[];
  allOf?: JsonSchema[];
  $ref?: string;
  $defs?: Record<string, JsonSchema>;
  definitions?: Record<string, JsonSchema>;
  readOnly?: boolean;
}

export interface FieldError {
  /** dotted path ("tools.reservation.create.scope") or path segments */
  path: string | Array<string | number>;
  message: string;
}

/** A security downgrade found by validate/apply/rollback (contract A4). */
export interface SecurityWarning {
  /** machine code, e.g. "require_dpop_disabled" (optional) */
  code?: string;
  /** dotted config path, when the server gives one */
  path?: string;
  message: string;
}

export interface ValidateResult {
  ok: boolean;
  errors: FieldError[];
  /** unified YAML diff against the running config */
  diff: string;
  warnings: string[];
  /** downgrades that need confirm_security_downgrade: true on apply/rollback */
  security_warnings: SecurityWarning[];
}

/** Options for apply / rollback. */
export interface WriteOptions {
  /** acknowledge the listed security downgrades (sends confirm_security_downgrade: true) */
  confirmSecurityDowngrade?: boolean;
}

export interface ApplyResult {
  version_sha: string;
}

export interface ConfigVersion {
  sha: string;
  ts: Timestamp;
  author: string;
  comment: string;
}

export interface ConfigVersionDetail {
  sha: string;
  config: JsonObject;
  ts?: Timestamp;
  author?: string;
  comment?: string;
}

export interface AuditVerifyResult {
  ok: boolean;
  checked: number;
  /** reasons include "hash mismatch", "prev_hash mismatch", "signature invalid",
   *  "chain head mismatch (rows removed or rewritten)" */
  first_bad?: { id: string | number; reason: string } | null;
  /** newest row; compare with an external copy (metric agentgw_config_audit_head) to detect truncation */
  head?: { id: string | number; hash: string } | null;
  /** pre-A3 rows before the first signed row: hash-chained but unsigned, accepted with a warning */
  legacy_unsigned?: number;
  /** server sentences, e.g. explaining legacy_unsigned (rendered as text) */
  warnings?: string[];
}

export interface AuditRow {
  id: number | string;
  ts: Timestamp;
  author: string;
  action: string;
  before_sha: string | null;
  after_sha: string | null;
  comment: string;
  prev_hash: string;
  hash: string;
  /** A4: security downgrades the author confirmed (server stores a JSON-encoded list) */
  security_ack?: string | string[] | null;
  /** A3: Ed25519 JWS over the row hash */
  sig?: string | null;
}

/* ---------- client interface (implemented by HttpApi and MockApi) ---------- */

export interface AdminApi {
  session(): Promise<Session>;
  overview(): Promise<Overview>;
  timeseries(metric: TimeseriesMetric, window: TimeWindow, step?: number): Promise<TimeseriesPoint[]>;
  usage(q: UsageQuery): Promise<UsageRow[]>;
  receipts(q: ReceiptQuery): Promise<Page<ReceiptSummary>>;
  receipt(id: string): Promise<ReceiptDetail>;
  verifyReceipts(req: ReceiptVerifyRequest): Promise<ReceiptVerifyResult>;
  events(q: EventQuery): Promise<AdminEvent[]>;
  agents(): Promise<AgentInfo[]>;
  directories(): Promise<DirectoryStatus[]>;
  config(): Promise<ConfigSnapshot>;
  configSchema(): Promise<JsonSchema>;
  validateConfig(config: JsonObject): Promise<ValidateResult>;
  applyConfig(config: JsonObject, comment: string, ifMatch: string, opts?: WriteOptions): Promise<ApplyResult>;
  history(): Promise<ConfigVersion[]>;
  historyVersion(sha: string): Promise<ConfigVersionDetail>;
  rollback(sha: string, comment: string, ifMatch: string, opts?: WriteOptions): Promise<ApplyResult>;
  audit(cursor?: string): Promise<Page<AuditRow>>;
  verifyAudit(): Promise<AuditVerifyResult>;
}
