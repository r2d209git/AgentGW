# AgentGW Admin Console — CONTRACT (phase 4)

Purpose: an operator tool for AgentGW. It covers three things.

1. **Observability**: traffic, latency, errors, denials, alarms, receipts, agents, directories, and state health.
2. **Configuration status**: what is running now and where it came from.
3. **Configuration change**: edit, add, and remove tools, scopes, limits, and directories. Every change is validated, diffed, audited, and reversible.

User-facing text is Korean. Code and identifiers are English.

## Packaging principle — core standalone, console as an optional plugin (user requirement)

- `agentgw` (core) MUST install and run with no console: no admin routes, no UI assets, no extra
  dependencies, no behaviour change. Core owns only cheap, always-on primitives: the metrics registry, the event
  log, the config manager (validate / diff / atomic write / swap / history / audit), and a versioned **plugin API**.
- `agentgw-admin` (plugin) is a separate Python distribution: `plugins/agentgw-admin/` → package `agentgw_admin`.
  It holds the admin API router, admin auth, the admin listener, and the built SPA as package data (`agentgw_admin/static/`).
  Install with `pip install agentgw-admin` (or `pip install agentgw[admin]`, an extra that only pulls `agentgw-admin`).
- Discovery: Python entry points, group `agentgw.plugins` (`admin = agentgw_admin:plugin`). Core loads ONLY the
  plugins named in config `plugins:`. A named plugin that is not installed → startup error with an install hint.
  An installed plugin that is not named → not loaded.
- Plugin API (`agentgw.plugin`, `PLUGIN_API_VERSION = 1`; a plugin declares `requires_api = 1` and core
  refuses an incompatible plugin):
  ```python
  class Plugin(Protocol):
      name: str
      requires_api: int
      def config_model(self) -> type[BaseModel]              # validates the plugin's own `plugins.<name>` block
      async def start(self, ctx: PluginContext, cfg: BaseModel) -> None
      async def stop(self) -> None
  class PluginContext:                                       # read-mostly facade; no access to keys/secrets
      def config(self) -> GatewayConfig                      # current immutable snapshot (secrets redacted view via redacted_config())
      def redacted_config(self) -> dict
      config_manager: ConfigManager                          # validate/diff/apply/rollback/history/audit (core enforces rules)
      metrics: MetricsRegistry; events: EventLog
      queries: ObservabilityQueries                          # usage, receipts(+verify), directories, agents, state health, timeseries
      def add_listener(self, app: ASGIApp, bind: str, tls: TLSConfig | None) -> None   # extra uvicorn Server on the same loop
      build_info: dict
  ```
- Optional core-only Prometheus endpoint without the plugin: `observability: { metrics_bind: null }` (off by
  default; when set, a tiny separate listener serves `/metrics` only). The plugin also serves `/metrics`.
- Repo layout: `gateway/` (core), `plugins/agentgw-admin/` (pyproject, `src/agentgw_admin/`, `tests/`),
  `plugins/agentgw-admin/web/` (the SPA source; `pnpm build` writes into `src/agentgw_admin/static/`).
- Tests must prove: core test suite passes with `agentgw_admin` NOT installed; core starts with `plugins:` absent;
  naming an uninstalled plugin fails clearly; the plugin works when installed and named.

## Architecture (when the plugin is enabled)

```
operator browser ──HTTPS──> admin listener (plugin; default 127.0.0.1:9101, separate from the public MCP listener)
                               ├── /admin/            static SPA (agentgw_admin/static)
                               ├── /admin/api/...     JSON admin API (agentgw_admin router)
                               └── /metrics           Prometheus text exposition
public listener (/mcp, /.well-known/...)  never serves any admin route
```

- The admin listener is registered via `ctx.add_listener`; it shares the process, runtime, and StateStore.
- A non-loopback `bind` requires `tls` unless `dev.allow_insecure_admin: true`.

## Config (`gateway.yaml`)

Core (always, plugin or not): `config_history: { dir: "var/config-history", keep: 50 }` — owned by ConfigManager.

```yaml
plugins:
  admin:                        # present only when the console plugin is wanted
    bind: "127.0.0.1:9101"
  tokens:                       # bearer tokens; only SHA-256 hex digests are stored
    - { name: "ops-oncall", role: viewer, sha256: "<hex>" }
    - { name: "platform",   role: editor, sha256: "<hex>" }
  tls: { cert: "...", key: "..." }           # optional
```

- `python -m agentgw_admin token --name X --role editor` prints a new random token once, together with the YAML line containing its digest.
- **Roles:**
  - `viewer`: all GET endpoints and `/metrics`.
  - `editor`: viewer plus validate, apply, and rollback.
- **Auth:** `Authorization: Bearer <token>`, compared in constant time against the stored digests.
  - Failures are rate-limited per IP: 10 per minute, then 429.
  - Each request is logged with the token name, never the token itself.
- No cookies, so no CSRF surface. The SPA keeps the token in `sessionStorage` only.
- **Security headers on admin responses:** `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` (API only).

## Observability (owner: ops)

`agentgw.observability`:

- `Metrics` registry: in-process and exposed in Prometheus text format. Metrics:
  - `agentgw_requests_total{tool,result,code}`
  - `agentgw_request_duration_seconds` histogram `{tool}`, with buckets from 5 ms to 30 s
  - `agentgw_upstream_requests_total{outcome=ok|tool_error|upstream_error|unknown|not_sent}`
  - `agentgw_upstream_duration_seconds`
  - `agentgw_denials_total{reason}`, covering limit, step_up_denied, scope, signature, token, dpop, and rate_limited
  - `agentgw_ciba_total{outcome}`
  - `agentgw_directory_fetch_total{outcome}`
  - `agentgw_alarms_total{kind}`
  - `agentgw_idempotency_total{state}`
  - `agentgw_state_errors_total`
  - `agentgw_receipts_total{result}`
  - `agentgw_build_info{version}`
  - `agentgw_config_version_info{sha}`
- Label values are bounded: tool names come from config, and unknown values become `other`.
- `EventLog`: a bounded ring buffer (default 5,000) of structured events.
  - Kinds: `alarm`, `denied`, `config_change`, `directory`, `ciba`, `upstream_unknown`.
  - Event fields: `{id, ts, kind, severity, tool?, agent?, user_hash?, code, message}`.
  - `alarm` and `config_change` events are also persisted to sqlite table `admin_events`, retained 90 days.
  - **No raw user identifiers.** Use `user_hash` = first 12 hex characters of `sha256(sub)`.
- Every place that logs an ALARM, or returns a denial or error, also records a metric and an event. Wire this through one helper so nothing is missed.
- Timeseries: an in-process ring of 1-minute buckets kept for 7 days (requests, errors, p95 latency, denials).
- Usage aggregates: sqlite queries over the existing usage table.
- Receipts listing: by cursor or id, plus chain verification over a range (re-hash, check `prev`, verify the JWS with the receipt key).
- Directory cache snapshot: for each url, `{verified_keys, expires_at, stale, refresh_privileged, last_error, last_fetch}`.
- State health: backend, ping latency, and key counts where cheap.

## Admin API (owner: gateway, inside `plugins/agentgw-admin`; it calls only the plugin API). All paths are under `/admin/api`; JSON only; errors use `{error, message}`.

| Method & path | Role | Returns |
|---|---|---|
| GET `/session` | viewer | `{name, role}` (used for the login check) |
| GET `/overview` | viewer | uptime, version, config sha, req/s 1m/5m/1h, error %, p50/p95/p99, top tools, denials by reason, alarms 24h, upstream health, state health, receipt chain head |
| GET `/timeseries?metric=&window=1h\|24h\|7d&step=` | viewer | `[{t, value, labels}]` |
| GET `/usage?from=&to=&group_by=tool\|agent\|result\|day&limit=` | viewer | aggregated rows |
| GET `/receipts?cursor=&limit=&tool=&result=` / GET `/receipts/{id}` | viewer | paged list / one receipt (decoded claims and the raw JWS) |
| POST `/receipts/verify` `{from_id?, to_id?}` | viewer | `{ok, checked, first_bad?: {id, reason}}` |
| GET `/events?since_id=&kind=&severity=&limit=` | viewer | events, newest first |
| GET `/agents` | viewer | known agents: directory URL, key thumbprints, last seen, request counts 24h |
| GET `/directories` | viewer | cache snapshot |
| GET `/config` | viewer | `{version_sha, loaded_at, source_path, editable_sections, config}` with secrets redacted (`"***"`) |
| GET `/config/schema` | viewer | JSON Schema of the editable sections (generated from the pydantic models); drives the UI forms |
| POST `/config/validate` `{config}` (editable sections only) | editor | `{ok, errors:[{path, message}], diff: unified YAML diff, warnings}` |
| PUT `/config` `{config, comment}` + `If-Match: <version_sha>` | editor | `412` if stale; otherwise validate, write, hot-reload, audit, then `{version_sha}` |
| GET `/config/history` / GET `/config/history/{sha}` | viewer | versions `{sha, ts, author, comment}` / that version (redacted) |
| POST `/config/rollback` `{sha, comment}` + `If-Match` | editor | same as PUT |
| GET `/audit?cursor=` | viewer | config audit trail (hash-chained rows: `{id, ts, author, action, before_sha, after_sha, comment, prev_hash, hash}`) |

### Editable sections (hot-reloadable)

- **Editable:** `service` (display fields only), `tools`, `scopes`, `methods`, `authorization` (non-secret limits only: rar_usage_ttl_s, ciba guard numbers, require_dpop), `idempotency`, `ratelimit`, `directory`, `metering.billable_http_status`, and the allow-list of agent directories.
- **Restart-only (read-only in the UI, marked as such):** listeners and public_base_url, the `upstream` target, `state` backend, keys and secrets, `plugins` itself, and storage paths.
- New directory URLs still go through the existing SSRF rules (HTTPS only; private IPs refused) at fetch time. Validation also rejects non-https URLs unless `dev.allow_private_ips`.
- **Apply:**
  1. Build a new immutable `GatewayConfig` by merging the edited sections into the current config.
  2. Run the full validation, including the P3/P4 checks.
  3. Write YAML atomically (temp file, fsync, rename) and copy it into the history directory.
  4. Atomically swap the runtime config snapshot. In-flight requests keep the snapshot they started with.
  5. Rebuild the derived objects: tool table, closed schemas, rate limits, and directory allow-list.
  6. Write the audit row and emit a `config_change` event.

  Any failure before step 4 leaves the running config untouched.
- Concurrency: one apply at a time (asyncio lock) plus the `If-Match` optimistic check.

## Frontend (owner: frontend) — `plugins/agentgw-admin/web/`

- **Stack:** React 19, TypeScript (strict), Vite, pnpm, React Router, TanStack Query.
  - Charts: a lightweight lib (uPlot or Recharts).
  - Tests: Vitest with Testing Library.
  - YAML diff: render the server's unified diff.
  - Forms: generated from `/config/schema` with hand-tuned layouts for tools and scopes.
- Dev server proxies `/admin/api` and `/metrics` to `127.0.0.1:9101`. `pnpm build` outputs into `plugins/agentgw-admin/src/agentgw_admin/static/`, which the plugin serves at `/admin/` (base path `/admin/`).
- **Screens (Korean UI):**
  1. 로그인: token input; check with `/session`; viewer/editor badge.
  2. 개요: KPI strip (req/s, error %, p95, denials, alarms), traffic and latency chart, denials by reason, top tools, health of upstream, state, directory, and receipt chain.
  3. 트래픽·사용량: time range and group-by, chart and table, CSV export.
  4. 이벤트·경보: live list with 5-second polling, filters by kind and severity, detail drawer.
  5. 영수증: table, receipt detail (claims, raw JWS, copy), "체인 검증" button with result.
  6. 에이전트·디렉터리: agents table and directory cache status (signed keys, expiry, stale, errors).
  7. 설정:
     - section navigation, with current values and source/version;
     - tools editor: list, add, edit, delete, covering scope, mutating, amount pointer, input_schema JSON editor, approval_message template with a preview;
     - scopes editor: step_up, consent mode;
     - limits, idempotency, rate limits, directory allow-list.
     - Restart-only fields are shown as read-only with a lock note.
     - "검증" shows errors per field and the diff; "적용" asks for a comment, sends `If-Match`, and handles 412 by offering a reload.
  8. 변경 이력·감사: history list, diff between versions, rollback (editor only).
- **Design:** a deliberate dense operations-console look in the Swiss/International style.
  - Clear typographic hierarchy, tabular numerals for metrics, and semantic colour (ok / warn / danger / neutral) — not decorative colour.
  - Both light and dark themes, with keyboard focus states and visible focus rings.
  - Respect `prefers-reduced-motion`. No external fonts or CDNs, because the CSP is `'self'` only.
- **Accessibility:** semantic landmarks, labelled form controls, table headers, and charts with a text or table alternative.
- Never render server strings as HTML. Event messages and receipt claims are shown as text only.
- Done when: `pnpm build` and `pnpm test` pass, TypeScript reports no errors, and the app works against the real admin API in the demo (`run_demo.sh --admin` or a documented command).

## Team

- `ops` (core): `agentgw/observability/` (metrics registry, event log, timeseries, `ObservabilityQueries`), wiring
  into existing code paths, optional core `observability.metrics_bind`; tests.
- `gateway` (core + plugin backend): `agentgw/plugin.py` (API, entry-point loading, version check,
  `add_listener`), `agentgw/config_manager.py` (validate/diff/atomic write/swap/history/audit; hot reload of
  derived objects), config `plugins:`; then `plugins/agentgw-admin/` Python package (router, auth, CSP, static
  serving, `python -m agentgw_admin token`); tests for both (≥80% coverage), including "core without plugin".
- `frontend`: `plugins/agentgw-admin/web/` only.
- `secreview`: reviews the plugin API boundary and the admin surface once they land.
- Order: gateway publishes `agentgw/plugin.py` + ConfigManager signatures first and agrees ObservabilityQueries
  return shapes with ops; frontend works from this contract with typed mocks (`src/api/mock.ts`) until the admin
  API runs, then switches. Each agent reports "<NAME> ADMIN DONE: summary" to lead.

## Security review fixes (docs/reviews/admin-console-security-review.md) — CONTRACT CHANGES

Each fix needs a regression test that ports secreview's PoC (`secreview-tmp/p4/`) and asserts the FIXED behaviour.

- A1 (MEDIUM, gateway): `tools.*.rest.path` must start with `/`, contain no `//`, `@`, `\`, `#`, control chars,
  scheme, or `..` segment, and `{param}` placeholders only as whole segments; validated at load AND apply.
  At request time `upstream/rest.py` builds the URL by joining onto the parsed `base_url` and asserts the result
  has the same scheme/host/port as `base_url` (else `upstream_error`, nothing sent). Path params are percent-
  encoded as single segments (`/` → `%2F`).
- A2 (MEDIUM, ops): the memory rate-limit store never fails because of many distinct bucket configs: configs
  are keyed per (capacity, refill) with LRU eviction of configs not used by the current snapshot; hot reload
  never produces 503. Same guarantee for Redis (no per-config limit).
- A3 (LOW, gateway): audit rows carry an Ed25519 JWS over the row hash using the receipt signing key
  (`kid` = receipt key thumbprint); `verify_audit` checks signatures + chain. The head `{id, hash}` is exported
  as metric `agentgw_config_audit_head{id}` (value = id) and in every `config_change` event, so truncation is
  detectable against an external copy.
- A4 (LOW, gateway + frontend): `validate`/`apply`/`rollback` compute `security_warnings` for downgrades
  (require_dpop, directory.require_signed_response, agents.registered_only true→false; a scope losing
  `step_up`; a tool losing `mutating`/`amount`; rate limits or `max_keys_per_user` raised >10×; new
  allowed_directories). If non-empty, apply/rollback require `"confirm_security_downgrade": true`, else 409
  `agentgw_config_confirm_required` with the list. Audit row records the confirmation. Frontend shows the list
  and asks for explicit confirmation.
- A5 (LOW, gateway): hot reload rebuilds the CIBA client (poll interval / timeout / max_per_minute) and the
  in-flight TTL from the new snapshot; in-flight requests keep their old client.
- A6 (LOW, gateway/plugin): a request with a VALID token is never rate-limited by the failure counter; only
  failed authentications count, and only unauthenticated/invalid requests from a locked IP get 429.
- A7 (LOW, gateway): `redacted_config` strips URL userinfo and redacts query params named like
  token|key|secret|password|sig|auth (any URL-valued field), plus existing secret fields.
- A8 (LOW, ops): `user_hash` = first 32 hex of HMAC-SHA256(install_salt, sub); `install_salt` is 32 random bytes
  created once and stored in the metering DB (meta table). Receipt listings/details in the admin API show
  `sub` only as that hash (raw JWS still available to editors only, flagged in the UI).
- A9 (LOW, gateway): `service.operator` becomes restart-only (it anchors RAR `merchant` checks).
  `approval_message` stays editable but every `{field}` must be a property of that tool's `input_schema`
  (or `service`/`tool`), and edits to it produce a security warning (A4).
