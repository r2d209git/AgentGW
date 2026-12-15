**English** | [한국어](README.ko.md)

# AgentGW gateway (`agentgw`)

The AgentGW core: an ACI (Agent Connect Interface) implementation. A FastAPI gateway placed in front of an existing service so AI agents get standardized AAA over MCP:
agent identity (RFC 9421 signatures, Web Bot Auth), user tokens (RFC 9068 JWT + `aci:*` scopes),
rate limits, metering and signed receipts. Interface contract: `docs/design/gateway-architecture.md`.
Crypto and hot-path state come from the Rust extension `agentgw_core` (`core/agentgw-core-py`).

## Run

```bash
# from the repo root; agentgw_core must already be built into .venv (see core/)
uv pip install --python .venv/bin/python -e gateway
.venv/bin/python -m agentgw --config path/to/gateway.yaml --host 127.0.0.1 --port 8000
# or: AGENTGW_CONFIG=path/to/gateway.yaml .venv/bin/python -m agentgw

# tests (no network needed)
.venv/bin/pytest gateway/tests --cov=agentgw

# end-to-end demo: mock upstream :9000, agent key directory :9100, mock CIBA AS :9200, gateway :8000
bash examples/restaurant/run_demo.sh
```

## Endpoints

| Path | Purpose |
|---|---|
| `POST /mcp` | MCP JSON-RPC (authority → signature → agent rate limit → nonce → token → DPoP → user rate limit → schema → scope → [L3] → upstream → metering → receipt) |
| `GET /.well-known/aci.json` | ACI manifest (`aci_version` 0.2, scopes, pricing, limits, `receipts`) |
| `GET /.well-known/oauth-protected-resource[/mcp]` | RFC 9728 resource metadata |
| `GET /.well-known/aci-receipt-keys.json` | public JWKS for receipt verification |
| `GET /healthz` | liveness |

## Config (`gateway.yaml`)

Schema and defaults: `src/agentgw/config.py`; full example: `examples/restaurant/gateway.yaml`.
Relative file paths resolve against the YAML file's directory.

- `public_base_url` + `mcp_path` = OAuth resource (token `aud`).
- `public_base_url` also fixes the expected `@authority`; other `Host` values get 421.
- `upstream`: `{type: rest, base_url}` (gateway is the MCP server; tools map to REST via `tools.*.rest`)
  or `{type: mcp, url}` (forward to an existing MCP server; JSON or SSE responses).
  Both take `timeout_s` (total deadline) and `max_response_bytes` (4 MiB).
- `authorization`: `issuer`, `jwks_file` **or** `jwks_uri`, `algs`, `scopes` (risk/consent/step_up), `leeway_s` (30),
  `require_dpop` (false: mutating tools need a `cnf.jkt` token), `dpop_max_age_s` (60),
  `ciba: {endpoint, token_endpoint, client_id, client_auth: none|client_secret_basic, client_secret_env,
  poll_interval_s, timeout_s, max_per_minute (5)}` (required when a scope has `step_up: ciba`),
  `rar_usage_ttl_s` (30 days; RAR usage counter lifetime when a grant has no `valid_until`).
- `agents`: `registered_only`, `allowed_directories` (key directory URLs).
- `directory`: `require_signed_response` (**true**), `max_signature_validity_s` (86400, max 7 days). A key
  from a `Signature-Agent` directory is trusted only if the directory **response** carries a valid HTTP
  Message Signature made with that key (draft-meunier-http-message-signatures-directory): one
  `Signature-Input`/`Signature` member per key, covering exactly `("@authority";req)` (the directory URL's
  authority), `tag="http-message-signatures-directory"`, `keyid` = RFC 7638 thumbprint, `created` and a
  required `expires`. Unsigned keys are dropped; a directory with no verified key is treated as unavailable
  (401 `aci_signature_invalid`, logged as `unsigned_directory`), and the cache TTL is capped at the
  earliest signature `expires`. `false` keeps unsigned directories working (WARNING logged once per URL) —
  migration only. Directory operators sign with `agentgw_core.sign_directory_response(authority,
  private_jwks_json, created, expires)`; see `examples/restaurant/agent_directory.py` (re-signed per
  request, valid 1 hour).
- `signature`: `max_age_s` (60), `require_nonce` (**true**). `authorization` (and `dpop`) must be covered
  components when present.
- `limits`: `rpm_per_agent`, `rpm_per_user`, `max_body_bytes` (1 MiB).
- `metering`: `db_path` (sqlite), `price_krw` per scope, `billable_http_status` (400/404/409/422).
  Billed: `ok`, `tool_error` (those REST statuses, MCP `-32602`); price 0: `upstream_error`, `upstream_unknown`, `denied`, `receipt_failed`.
- `receipts`: `signing_key_file` (Ed25519 private JWK), `retention_days` (1825).
- `idempotency`: `ttl_s` (86400), `denied_ttl_s` (600, denials), `max_keys_per_user` (1000 → 429). `state`: `{backend: memory}` or `{backend: redis, redis_url}`.
- `methods` (mcp mode): extra MCP methods → scope, e.g. `{"resources/read": "aci:read"}`; anything else
  outside `initialize`/`ping`/`tools/list`/`tools/call`/`notifications/*` is `-32601`.
- `tools.<name>`: `scope`, `description`, `title`, `input_schema` (draft 2020-12, enforced, top-level
  `type: object`; every nested object gets `additionalProperties: false` unless set — to compose object
  schemas with `allOf`/`anyOf`/`oneOf`/`if`, put `unevaluatedProperties: false` on the composing schema:
  its branch roots are then left open (nested objects still closed); without it each branch is closed and
  rejects the other branches' fields), `mutating` (→ L3 +
  receipt; required when the tool has `amount` or a `step_up` scope; `methods` cannot map step-up scopes), `amount` (`value` JSON Pointer
  into arguments + `currency_const`/`currency`), `action` (RAR action), `approval_message` (CIBA
  binding_message template, plain `{arg}` / `{arg:,}` fields + `{service}`/`{tool}`), `result` (JSON Pointer
  into the upstream result for the receipt's `result`), `rest: {method, path}` with `{param}` templates.
  Tools not listed are denied.

## L3 (mutating tools)

DPoP (if bound / `require_dpop`) → `Idempotency-Key` (required; `done` replays with
`Idempotent-Replayed: true`, conflict 422, in-flight 409) → RAR static checks → CIBA step-up → atomic RAR
consume → upstream → receipt (`idempotency_key`, `approval`). Limit and step-up denials return 403 with a
signed `result: "denied"` receipt in the body (stored for `denied_ttl_s`). Failures before the request
reached the upstream (connect refused, step-up timeout) release the key and the consumed limit so the agent
can retry with the same key. Failures after sending (read timeout, dropped connection, 5xx, malformed or
oversized response, MCP reply without a matching id / `result` xor `error`, or any unexpected exception
once the upstream call has started) keep the limit consumed. From the upstream call onward the work runs as
a detached, shielded task (drained at shutdown): a client disconnect never aborts the key, the outcome is
still stored and a retry replays it. Failures after sending are stored as a final 502/504
`aci_upstream_outcome_unknown` (alarm log, usage `upstream_unknown`): a retry never re-executes. The upstream
receives `Idempotency-Key: "<hex sha256(agent,user,key)>"` to dedupe on its side. RAR usage is counted per
grant (`grant_id` claim, else issuer+subject+client+detail), not per token, so refreshing a token does not
reset limits. CIBA: one pending request per user, `max_per_minute`, 3 consecutive denials → 10 min cooldown;
AS failures return the fixed message `step_up_unavailable`.
- `dev`: `allow_insecure_http`, `allow_private_ips` — local demos only, never in production.

## State backend & workers

`state: {backend: memory | redis, redis_url, key_prefix: "aci:"}` holds rate limits, signature nonces,
DPoP `jti`s, Idempotency-Key entries, RAR usage and CIBA guards.

- **memory** (default): per process, for a single worker only. At startup it takes an exclusive
  `fcntl.flock` on `<metering.db_path>.memory.lock`; a second process (e.g. `uvicorn --workers N`,
  `gunicorn -w N`, a second instance on the same data directory) refuses to start with an error.
  `python -m agentgw --workers N` / `$WEB_CONCURRENCY > 1` are rejected up front. Set
  `dev.allow_memory_multiworker: true` only for tests: workers would then NOT share limits,
  idempotency or replay protection. When the idempotency table is full, only rejected (4xx) entries are
  evicted; successful and outcome-unknown entries never are, so new keys get 429 instead.
- **redis** (required for several workers or instances): atomic Lua scripts; single primary or
  Sentinel (Redis Cluster is not supported: idempotency scripts touch two keys). Redis errors fail
  closed with 503.
- Plugins (`plugins:`) and `observability.metrics_bind` open an extra listener, so they also require a
  single worker (`--workers N` / `$WEB_CONCURRENCY > 1` is refused).

## Observability

`agentgw.observability` is always on and cheap. The admin plugin only reads it.

- **Metrics** (Prometheus text): `agentgw_requests_total{tool,result,code}`, `agentgw_request_duration_seconds`,
  `agentgw_upstream_requests_total{outcome}`, `agentgw_upstream_duration_seconds`, `agentgw_denials_total{reason}`,
  `agentgw_ciba_total`, `agentgw_directory_fetch_total`, `agentgw_alarms_total{kind}`, `agentgw_idempotency_total`,
  `agentgw_state_errors_total`, `agentgw_receipts_total`, `agentgw_build_info`, `agentgw_config_version_info`.
  Label values are bounded: tool names come from config, and anything unknown becomes `other`.
- **Events**: a ring of the last 5000 events (`observability.event_buffer`). `alarm` and `config_change`
  events are also stored in the sqlite table `admin_events` and kept for 90 days
  (`event_retention_days`). Users appear only as `user_hash`: the first 32 hex characters of
  `HMAC-SHA256(install_salt, sub)`. `install_salt` is 32 random bytes created once in the metering DB
  (`meta` table). Receipt views show the subject only as that hash; the raw JWS is returned only on request,
  and the admin API gives it to editors only.
- **Timeseries**: 1-minute buckets for 7 days (requests, errors, denials, p50/p95/p99, upstream errors).
- **Wiring**: code paths report through the helpers in `observability.hooks`:
  - `observe_error` in `AciError.to_response`
  - `alarm(kind, ...)`, which also logs `ALARM <kind> ...`
  - `track_upstream`, `observe_ciba`, `observe_directory`, `observe_idempotency` and `observe_receipt`.
- **Core-only `/metrics`**: set `observability: {metrics_bind: "127.0.0.1:9102"}`. It is off by default.
  This listener serves only `GET /metrics` and has no auth, so keep it on loopback or a private network.
- **External tools**: the [monitoring guide](../docs/monitoring.md) covers Prometheus scrape configs, alert rules, Grafana panels and shipping events and usage to Kibana.

## Plugins (phase 4) — core runs alone

Core has no admin routes, no UI assets and no extra dependencies. Plugins are separate Python
distributions advertised through the entry-point group `agentgw.plugins`. A plugin is loaded
**only** when it is named under `plugins:`.

- A plugin that is named but not installed fails startup with an install hint.
- A plugin that is installed but not named is ignored.
- With no `plugins:` block, core never even reads the entry points.

```yaml
plugins:
  admin:                                  # pip install agentgw-admin  (or agentgw[admin])
    bind: "127.0.0.1:9101"                # separate listener; never on the MCP listener
    tokens:                               # bearer tokens: SHA-256 hex digests only
      - { name: "platform", role: editor, sha256: "<hex>" }   # python -m agentgw_admin token ...
    # tls: { cert: "admin.crt", key: "admin.key" }  # required for a non-loopback bind
config_history: { dir: "var/config-history", keep: 50 }       # core: versions + audit trail
```

- **Plugin API** (`agentgw.plugin`, `PLUGIN_API_VERSION = 1`):
  - A plugin has `name` and `requires_api`, which must equal 1 or the plugin is refused.
  - It provides `config_model()` (validates its `plugins.<name>` block), `start(ctx, cfg)` and `stop()`.
  - `PluginContext` is read-mostly and gives no access to keys, secrets or the raw StateStore. It exposes
    `config()`, `redacted_config()`, `config_manager`, `metrics`, `events`, `queries`, `build_info` and
    `add_listener(app, bind, tls)`.
  - `add_listener` starts an extra uvicorn Server on the same event loop. A non-loopback bind needs
    `tls` unless `dev.allow_insecure_admin: true`.
  - Because plugins run an extra listener, a multi-worker run is refused when `plugins:` is set.
- **ConfigManager** (`agentgw.config_manager`):
  - It covers validate, diff, atomic write, hot swap, history and a hash-chained audit trail.
  - **Editable sections:** `service`, `tools`, `scopes` (= `authorization.scopes`), `methods`,
    `authorization.{require_dpop, rar_usage_ttl_s, ciba.{max_per_minute, poll_interval_s, timeout_s}}`,
    `idempotency`, `limits`, `directory`, `metering.billable_http_status` and
    `agents.allowed_directories`.
  - **Restart-only:** everything else.
  - **Apply order:**
    1. Merge the edited sections into the raw YAML.
    2. Run full validation, including the P3/P4 rules. Directory URLs must be https unless
       `dev.allow_private_ips`.
    3. Build the new derived objects: tool table, closed schemas, limiters, manifest and
       directory settings.
    4. Write the YAML atomically (temp file, fsync, rename) and copy it to `config_history.dir`.
    5. Swap the snapshot. In-flight requests keep the snapshot they started with.
    6. Write the audit row (`audit.db`, each row hashes the previous one) and emit a
       `config_change` event.
  - Any failure before the swap leaves the running config untouched.
  - Changes are serialized by a lock and an `If-Match` version check.
  - The first write drops YAML comments.
  - A config not loaded from a file (tests) is read-only.

### Security review fixes (docs/reviews/admin-console-security-review.md)

- **A1** `tools.*.rest.path`: absolute, no `//` `@` `\` `?` `#`, controls, spaces, `.`/`..` or encoded
  separators; `{param}` only as a whole segment (load *and* apply). At request time the URL is the
  parsed `base_url` with only its path extended, and scheme/host/port are re-checked (else
  `aci_upstream_error`, nothing sent). Path params are encoded as single segments (`/` → `%2F`).
- **A3** audit rows carry an Ed25519 JWS (`typ aci-config-audit+jws`, kid = receipt key
  thumbprint) over the row hash; the head `{id, hash}` is kept in `audit-head.json`, every
  `config_change` event and the `agentgw_config_audit_head` gauge. `verify` → `{ok, checked,
  first_bad, head, legacy_unsigned, warnings}`; a leading run of pre-signing rows is accepted
  (chain-checked, warned), an unsigned row after a signed one fails. Old rows are never re-signed.
- **A4** `security_warnings` (downgrades) need `confirm_security_downgrade: true`, else 409
  `agentgw_config_confirm_required`; the acknowledged list is stored in the audit row (`security_ack`).
- **A5** each snapshot gets its own CIBA client; in-flight transactions keep the old runner.
- **A7** redaction also strips URL userinfo and token/key/secret/password/sig/auth query values.
- **A9** `service.operator` is restart-only; `approval_message` fields must be input properties
  (or `service` / `tool`) and editing it is a security warning.

## TODO

- CIBA ping/push modes (poll only) and `private_key_jwt` client auth.
- DPoP server nonces (`use_dpop_nonce`) are not issued.
- Receipt chain is per sqlite file; multi-instance deployments need a shared receipt store.
- `GET /mcp` SSE stream (server → client messages) returns 405.
- `args_sha256` uses exact JCS (RFC 8785) since phase 2; hashes from phase-1 receipts with floats or
  big integers differ.
