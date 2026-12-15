**English** | [한국어](README.ko.md)

# agentgw-admin — AgentGW admin console (optional plugin)

The core gateway (`agentgw`) runs without this package. Install it only when you want the
console. The console covers observability, the running configuration and its source, and
validated, audited and reversible configuration changes.

```bash
uv pip install -e plugins/agentgw-admin           # or: pip install agentgw[admin]
python -m agentgw_admin token --name platform --role editor   # prints the token ONCE + YAML line
```

```yaml
# gateway.yaml
plugins:
  admin:
    bind: "127.0.0.1:9101"        # admin listener (never the public MCP listener)
    tokens:
      - { name: "ops-oncall", role: viewer, sha256: "<hex>" }
      - { name: "platform",   role: editor, sha256: "<hex>" }
    # tls: { cert: "admin.crt", key: "admin.key" }   # required for a non-loopback bind
    # failures_per_minute: 10     # auth failures per client IP before 429
    # max_body_bytes: 1048576
```

## Listener routes

The plugin registers its own listener through `PluginContext.add_listener`. It uses the same
process and event loop as the gateway.

| Path | Role | Notes |
|---|---|---|
| `/admin/` | none | SPA from `agentgw_admin/static/` (built by `web/` → `pnpm build`). Hashed `assets/` are immutable, and other paths fall back to `index.html`. |
| `/admin/api/...` | viewer / editor | JSON only. Errors use `{error, message}`. See `docs/design/admin-console.md`. |
| `/metrics` | viewer | Prometheus text. See the [monitoring guide](../../docs/monitoring.md) for Prometheus, Grafana and Kibana setup. |

## Security

- **Tokens:**
  - `Authorization: Bearer <token>` is compared in constant time against SHA-256 digests.
  - Plaintext tokens are never stored or logged. Logs carry the token name.
  - After 10 failures per minute from one IP, every request from that IP gets 429 with `Retry-After`, even one with a valid token.
- **Roles:**
  - `viewer`: every GET and `/metrics`.
  - `editor`: also `POST /config/validate`, `PUT /config` and `POST /config/rollback`.
- **CSRF:** there are no cookies, so there is no CSRF surface. The SPA keeps the token in `sessionStorage`.
- **Headers on every response:**
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`
  - `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`.
  - `Cache-Control: no-store` on `/admin/api` and `/metrics`.
- **Request bodies:**
  - Must be `application/json`.
  - Capped at `max_body_bytes`.
  - Parsed strictly (no NaN or Infinity).
- **Config changes** go through core's `ConfigManager`, which enforces the core rules:
  - an `If-Match` version check (412 when stale);
  - full validation (422 with per-field errors);
  - an atomic write, a history copy and a hash-chained audit row.

## Demo

```bash
cd examples/restaurant && ./run_demo.sh --admin   # console on http://127.0.0.1:9101/admin/
```

Tokens go to `examples/restaurant/var/admin-tokens.txt`. Set `AGENTGW_ADMIN_TOKEN=<token>` to keep the
same editor token across runs.

## Tests

```bash
cd plugins/agentgw-admin && ../../.venv/bin/python -m pytest --cov=agentgw_admin
```
