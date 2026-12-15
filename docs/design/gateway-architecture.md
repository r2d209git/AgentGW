# AgentGW — Architecture & Interface Contract (v0.2 prototype)

This doc is the **single source of truth** for parallel work on the gateway. Spec background:
`agent-connect-interface.html` (proposal v0.2). If you need to change a contract below, coordinate
with the other agent first (see "Team"), then update this file.

## Scope of this phase

Proposal conformance **L1 (identification) + L2 (read)**, plus signed receipts for mutating tools.
Out of scope for now (later phases): DPoP proof verification, RAR limit enforcement, CIBA step-up,
Idempotency-Key store, token exchange chains, payment adapters, multi-instance shared state (Redis).

## Stack decision

- **Interface (I/F): FastAPI** (Python 3.12) — HTTP endpoints, config, policy, MCP JSON-RPC handling, upstream proxy.
- **Performance-critical backend: Rust** — crypto and hot-path primitives, shipped as a PyO3 extension
  module `agentgw_core` built with maturin. No network I/O in Rust.

## Repository layout

```
ACI/
  agent-connect-interface.html        proposal (v0.2)
  docs/design/gateway-architecture.md this file
  .venv/                              shared Python 3.12 venv (uv). Use .venv/bin/python
  core/                               Rust workspace (owner: rustcore)
    Cargo.toml                        [workspace]
    agentgw-core/                         pure Rust lib, all logic + unit tests (cargo test)
    agentgw-core-py/                      PyO3 cdylib -> Python module `agentgw_core` (maturin)
      pyproject.toml
      agentgw_core.pyi                    type stubs (must match the API below)
  gateway/                            FastAPI app (owner: gateway)
    pyproject.toml                    package `agentgw` (src layout)
    src/agentgw/...
    tests/
  examples/restaurant/                mock REST upstream + gateway.yaml + demo agent (owner: gateway)
```

Toolchain: Rust is at `~/.cargo/bin` (not on PATH by default: `export PATH=$HOME/.cargo/bin:$PATH`).
Build the module into the shared venv: `cd core/agentgw-core-py && VIRTUAL_ENV=/home/sguser/ACI/.venv ../../.venv/bin/maturin develop --release`.

## Rust core Python API (`agentgw_core`) — CONTRACT

All JSON documents cross the boundary as `str` (JSON text) to keep the FFI simple and fast.
Errors raise `agentgw_core.AciCoreError` (subclass of `ValueError`) with attribute `.code: str`.

```python
class AciCoreError(ValueError):
    code: str   # one of the codes listed per function

# --- RFC 9421 HTTP Message Signatures (Web Bot Auth profile) ---
def verify_http_signature(
    method: str,                    # "POST"
    authority: str,                 # host[:port] as received (lowercase)
    path: str,                      # "/mcp"
    query: str | None,              # raw query without "?", or None
    headers: dict[str, str],        # lowercase header names -> raw values (combined)
    signature_input: str,           # raw Signature-Input header
    signature: str,                 # raw Signature header
    jwks_json: str,                 # {"keys":[...]} candidate public keys (OKP/Ed25519)
    now: int,                       # unix seconds
    max_age_s: int,                 # |now - created| must be <= max_age_s; expires (if present) must be > now
    required_components: list[str], # e.g. ["@method","@authority","@path","signature-agent"]
    label: str | None = None,       # pick this label; default: first label whose tag=="web-bot-auth", else first
) -> dict:
    """Returns {"label","keyid","alg","created","expires"(int|None),"nonce"(str|None),"tag"(str|None),
    "components": list[str]}.
    keyid MUST equal the RFC 7638 JWK thumbprint of one key in jwks_json.
    Supported derived components: @method @authority @path @query ; plain (lowercase) header names.
    @signature-params value = the raw inner-list+params text from Signature-Input for that label.
    Error codes: signature_malformed, signature_missing_component, signature_expired,
                 signature_unknown_key, signature_unsupported_alg, signature_invalid"""

def sign_http_signature(            # used by tests / demo agent / agent SDK
    method: str, authority: str, path: str, query: str | None,
    headers: dict[str, str], components: list[str],
    private_jwk_json: str, created: int, expires: int | None,
    nonce: str | None, tag: str | None = "web-bot-auth", label: str = "sig1",
) -> tuple[str, str]:               # (signature_input_value, signature_value); keyid = thumbprint, alg="ed25519"

# --- RFC 9530 Content-Digest ---
def content_digest(body: bytes) -> str                       # 'sha-256=:<b64>:'
def verify_content_digest(header: str, body: bytes) -> bool  # supports sha-256 and sha-512; False on mismatch;
                                                             # AciCoreError(digest_malformed|digest_unsupported)

# --- JWK / JWS (RFC 7515/7517/7638), algs: EdDSA (Ed25519), ES256 ---
def jwk_thumbprint(jwk_json: str) -> str                     # base64url SHA-256 (OKP and EC keys)
def generate_ed25519_jwk(kid: str | None = None) -> str      # private JWK JSON incl. "d"; kid defaults to thumbprint
def public_jwk(private_jwk_json: str) -> str                 # strip private members
def jws_sign(payload: bytes, private_jwk_json: str, typ: str | None = None) -> str   # compact, EdDSA, header has kid
def jws_verify(token: str, jwks_json: str, allowed_algs: list[str]) -> tuple[str, bytes]:
    """Returns (protected_header_json, payload_bytes). Key chosen by header kid (fallback: try all of matching kty).
    Error codes: jws_malformed, jws_unsupported_alg, jws_unknown_key, jws_invalid"""

# --- Hashing / canonicalization ---
def canonical_json(json_text: str) -> str    # sorted keys, no whitespace (JCS approximation; integers exact)
def sha256_hex(data: bytes) -> str
def sha256_b64url(data: bytes) -> str

# --- Hot-path state (thread-safe, in-process) ---
class RateLimiter:                            # token bucket per key
    def __init__(self, capacity: float, refill_per_sec: float, max_keys: int = 100_000) -> None: ...
    def check(self, key: str, now: float, cost: float = 1.0) -> tuple[bool, float, float]:
        """(allowed, retry_after_s, remaining_tokens)"""

class NonceCache:                             # replay protection for signature nonces
    def __init__(self, ttl_s: int, max_entries: int = 1_000_000) -> None: ...
    def check_and_insert(self, key: str, now: int) -> bool:   # True if new (accepted), False if replay
```

## Gateway request pipeline — `POST /mcp`

Order matters (cheapest rejection first). Each step maps to an ACI error code (see table).

1. Body size limit (default 1 MiB). `ACI-Version` header, if present, must be in supported list (`0.2`).
2. **Agent identity (L1)**: require `Signature-Input`, `Signature`, `Signature-Agent`.
   - Signature-Agent → directory URL (accept SF string `"https://..."`; or SF dictionary member for the label).
   - Registered-agents check: directory URL must be in `agents.allowed_directories` when `agents.registered_only`.
   - Fetch directory (JWKS) via `KeyDirectoryFetcher`: https only (unless `dev.allow_insecure_http`), block
     private/loopback/link-local IPs (unless `dev.allow_private_ips`), timeout 3s, max 64 KiB, cache with
     max TTL 3600s; on fetch failure use cached keys, else reject (fail-closed).
   - Required components: `@method @authority @path signature-agent`, plus `content-digest` when body is non-empty;
     verify `Content-Digest` against body.
   - Nonce replay check (`NonceCache`, key = keyid + nonce) if nonce present; `signature.require_nonce` config.
   - Agent id = directory origin (e.g. `https://agent.example`), plus keyid.
3. Rate limit per agent (`limits.rpm_per_agent`).
4. **User token (L2)**: `Authorization: Bearer <JWT>` (also accept `DPoP` scheme; proof verification is TODO).
   JWT access token (RFC 9068): verify sig via AS JWKS (static file or jwks_uri, cached), `iss`, `aud` == resource
   (MCP endpoint URL), `exp`/`nbf` with 30s leeway, `scope` (space-separated), `sub`, optional `act`, `jti`.
5. Rate limit per user (`limits.rpm_per_user`), key = sub.
6. JSON-RPC (single message; arrays rejected). Methods: `initialize`, `notifications/*` (202), `ping`,
   `tools/list`, `tools/call`. Others: forwarded in `mcp` upstream mode, `-32601` in `rest` mode.
   - `tools/list`: only tools present in config `tools` map (default deny) and whose scope ⊆ token scopes.
   - `tools/call`: tool must be in map; required scope must be in token scopes, else 403 insufficient_scope.
7. Upstream call:
   - `rest` mode: gateway itself is the MCP server. Tool config gives `method`, `path` (with `{param}` templates
     filled from arguments), remaining args → query (GET/DELETE) or JSON body. 2xx → MCP result
     `{"content":[{"type":"text","text":<json>}],"structuredContent":<json>}`; 4xx → result with `isError: true`;
     5xx/timeout → HTTP 502/504 `aci_upstream_error`.
   - `mcp` mode: forward JSON-RPC body to upstream MCP endpoint; handle JSON or SSE response; filter tools/list.
   - Always add internal identity headers to upstream: `X-ACI-User`, `X-ACI-Agent`, `X-ACI-Scopes`,
     `X-ACI-Request-Id`; never forward the user's Authorization or the agent signature headers.
8. Metering: one usage record per `tools/call` (sqlite): id, ts, agent, user, tool, scope, unit `tool_call`,
   price_krw (from config per scope), status (`ok|tool_error|upstream_error|denied`).
9. Receipts: for tools with `mutating: true` and successful (non-isError) result → JWS (EdDSA, `typ: aci-receipt+jwt`)
   with payload {rid, iss, iat, user, agent, delegation(from act chain), tool, args_sha256 (sha256 of
   canonical_json(arguments)), amount (via JSON Pointer in tool config, optional), result, billing, prev}.
   `prev` = sha256_b64url of previous receipt JWS (hash chain, per gateway instance; persisted in sqlite).
   Returned in result `_meta["aci/receipt"]` and response header `ACI-Receipt`.

## Other endpoints

- `GET /.well-known/aci.json` — manifest generated from config (proposal §05 shape, `aci_version: "0.2"`).
- `GET /.well-known/oauth-protected-resource` — RFC 9728 (`resource`, `authorization_servers`,
  `scopes_supported`, `bearer_methods_supported: ["header"]`, `resource_name`).
- `GET /.well-known/aci-receipt-keys.json` — public JWKS of receipt signing key(s).
- `GET /mcp` → 405. `GET /healthz` → `{"status":"ok"}`.

## Error responses (HTTP level; JSON body `{"error": code, "message": str, ...extra}`)

| Situation | HTTP | Code | Extra |
|---|---|---|---|
| bad/missing signature, digest mismatch, expired | 401 | `aci_signature_invalid` | `detail` = core code |
| replayed nonce | 401 | `aci_signature_replay` | |
| agent not registered / directory blocked | 403 | `aci_agent_not_allowed` | |
| missing/invalid/expired token | 401 | `aci_token_invalid` | `WWW-Authenticate: Bearer resource_metadata="<url>"` |
| scope missing | 403 | `aci_insufficient_scope` | `WWW-Authenticate: Bearer error="insufficient_scope", scope="<s>", resource_metadata="<url>"`; `required_scope` |
| rate limited | 429 | `aci_rate_limited` | `Retry-After` header |
| unsupported ACI-Version | 400 | `aci_version_unsupported` | `supported` list |
| malformed JSON-RPC / body too large | 400 / 413 | `aci_bad_request` | |
| unknown tool | JSON-RPC error `-32602` in a 200 response | | |
| upstream failure / timeout | 502 / 504 | `aci_upstream_error` | |

## Config (`gateway.yaml`, validated by pydantic; path via env `AGENTGW_CONFIG`)

```yaml
public_base_url: "https://api.example.co.kr"   # resource = public_base_url + mcp_path
mcp_path: "/mcp"
service: { name: "예시레스토랑", operator: "example.co.kr", terms: "https://example.co.kr/aci-terms" }
upstream: { type: rest, base_url: "http://127.0.0.1:9000", timeout_s: 10 }   # or type: mcp, url: ...
authorization:
  authorization_servers: ["https://auth.example.co.kr"]
  issuer: "https://auth.example.co.kr"
  jwks_file: "keys/as-public.jwks.json"      # or jwks_uri
  algs: ["EdDSA", "ES256"]
  scopes: { "aci:read": {risk: low}, "aci:reserve": {risk: medium, consent: per-session}, ... }
agents:
  registered_only: true
  allowed_directories: ["https://agent.example/.well-known/http-message-signatures-directory"]
signature: { max_age_s: 60, require_nonce: false }
limits: { rpm_per_agent: 600, rpm_per_user: 30 }
metering: { db_path: "var/agentgw.db", price_krw: { "aci:read": 0, "aci:reserve": 50 } }
receipts: { signing_key_file: "keys/receipt.jwk.json" }
tools:
  reservation.search:
    scope: aci:read
    description: "..."
    input_schema: { type: object, properties: {...} }
    rest: { method: GET, path: "/reservations/availability" }
  reservation.create:
    scope: aci:purchase
    mutating: true
    amount: { value: "/deposit", currency_const: "KRW" }   # JSON Pointer into arguments
    rest: { method: POST, path: "/reservations" }
dev: { allow_insecure_http: false, allow_private_ips: false }
```

## Python package structure (gateway) — suggested

`config.py` (pydantic models + loader) · `errors.py` (AciError → JSONResponse) · `identity.py`
(KeyDirectoryFetcher, SSRF guard, signature check) · `tokens.py` (JWKS cache, JWT checks) · `policy.py`
(tool→scope, filtering) · `ratelimit.py` · `metering.py` · `receipts.py` · `upstream/rest.py`, `upstream/mcp.py`
· `jsonrpc.py` · `app.py` (`create_app(config, *, http_client=None, directory_fetcher=None, clock=None)`) ·
`__main__.py` (uvicorn). Inject clock/fetcher/http client for tests. Files < 400 lines, functions < 50 lines.

## Quality bar

- Tests first where practical. Rust: `cargo test` in `core/`. Python: `.venv/bin/pytest gateway/tests --cov=agentgw` ≥ 80%.
- No secrets committed; example keys are generated by a script into `examples/restaurant/keys/` (gitignored).
- Immutable data style (frozen pydantic models / dataclasses) where reasonable.

## Phase 2 — L3 (transactions) + operational hardening — CONTRACT

Order: (a) security review of phase-1 gateway → fixes by file owner, (b) parallel phase-2 work below.

### File ownership in phase 2 (avoid edit conflicts)

- `rustcore`: `core/` only.
- `ops`: `gateway/src/agentgw/state/` (new), `directory.py`, `ratelimit.py`, `storage.py`, `metering.py`,
  and their tests. Also wires the StateStore into `app.py` construction (coordinate with `gateway`).
- `gateway`: everything else in `gateway/` + `examples/` (identity, tokens, policy, tool_call, pipeline, receipts, ...).
- `secreview`: read-only reviewer; reports findings to `lead` only.

### Rust core additions (`agentgw_core`, owner rustcore)

```python
def verify_dpop_proof(
    proof: str, method: str, htu: str, now: int, max_age_s: int,
    access_token: str | None, expected_jkt: str | None, allowed_algs: list[str],
) -> dict:
    """RFC 9449 §4.3 checks: typ=="dpop+jwt"; header jwk present, public-only (no "d"), alg allowed
    (EdDSA, ES256), signature valid with header jwk; claims htm==method, htu==htu (compare scheme+host+path,
    ignore query/fragment), |now-iat|<=max_age_s, jti present (<=256 chars); if access_token: ath ==
    b64url(sha256(access_token)); if expected_jkt: thumbprint(jwk)==expected_jkt.
    Returns {"jti","jkt","iat","htm","htu","nonce"(str|None)}.
    Error codes: dpop_malformed, dpop_unsupported_alg, dpop_invalid_signature, dpop_claim_mismatch,
                 dpop_expired, dpop_ath_mismatch, dpop_key_mismatch"""

def sign_dpop_proof(private_jwk_json: str, method: str, htu: str, iat: int, jti: str,
                    access_token: str | None = None, nonce: str | None = None) -> str   # EdDSA; tests/demo/SDK

def canonical_json(json_text: str) -> str   # NOW exact RFC 8785 JCS: ECMAScript number serialization,
                                            # keys sorted by UTF-16 code units, RFC 8785 test vectors
```

### StateStore (owner ops) — `agentgw.state`

```python
class StateStore(Protocol):     # all async; implementations: MemoryStateStore (wraps agentgw_core), RedisStateStore
    async def rate_limit(self, key: str, capacity: float, refill_per_sec: float, cost: float = 1.0
                         ) -> tuple[bool, float, float]                    # (allowed, retry_after_s, remaining)
    async def check_and_insert_nonce(self, key: str, ttl_s: int) -> bool  # True = new
    async def idem_begin(self, key: str, fingerprint: str, ttl_s: int) -> IdemResult
        # IdemResult.state: "new" (caller owns it) | "in_flight" | "done" (with stored response bytes + headers)
        #                   | "conflict" (same key, different fingerprint)
    async def idem_complete(self, key: str, response: StoredResponse, ttl_s: int) -> None
    async def idem_abort(self, key: str) -> None                          # release on non-final failure
    async def consume_limit(self, key: str, amount: int, max_amount: int | None,
                            max_uses: int | None, ttl_s: int) -> LimitResult   # atomic check+increment
        # LimitResult: allowed: bool, used_amount: int, used_count: int, reason: str|None
    async def aclose(self) -> None
```
Config: `state: { backend: memory | redis, redis_url: "redis://...", key_prefix: "aci:" }`.
Redis: atomic Lua scripts (token bucket, SET NX EX for nonce/idempotency, limit check+incr). Tests with
`fakeredis[lua]`. Clock injection for memory backend.
Ops also: DNS-rebinding defense in `directory.py` (resolve once, validate all IPs, connect to the pinned IP with
original Host header + TLS SNI via httpx `extensions={"sni_hostname": host}`); sqlite access off the event loop
(`asyncio.to_thread` or a dedicated writer thread).

### L3 features (owner gateway)

1. **DPoP** (RFC 9449): token with `cnf.jkt` MUST come with `Authorization: DPoP <tok>` + `DPoP` header proof;
   verify via `agentgw_core.verify_dpop_proof` (htu = public MCP URL, ath, expected_jkt=cnf.jkt); proof `jti` replay
   check via StateStore nonce (ttl = max_age). `authorization.require_dpop: bool` (when true, Bearer tokens
   without cnf are rejected for mutating tools). Errors: 401 `aci_token_invalid` with
   `WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="EdDSA ES256"`.
2. **Idempotency-Key** (IETF draft): required for `mutating` tools (400 `aci_idempotency_error` if missing,
   value = SF string, <=255 chars). Store key = agent + user + key; fingerprint = tool + args_sha256.
   done → replay stored response (same receipt, header `Idempotent-Replayed: true`); conflict → 422;
   in_flight → 409 `aci_idempotency_error`. TTL 24h (config `idempotency.ttl_s`). Upstream timeout → idem_abort.
3. **RAR limits** (RFC 9396): token `authorization_details` entries of type `aci_purchase`
   {actions?, merchant?, max_amount{currency,value}, valid_until?, max_uses?}. For tools with `amount`:
   amount must be <= max_amount, currency match, before valid_until, merchant == service.operator if present;
   usage counted per token `jti` via `consume_limit` (atomic) — only after step-up approval, before upstream.
   Violations → 403 `aci_limit_exceeded` with `remaining`. Tools with `amount` but token without matching
   authorization_details → 403 `aci_limit_exceeded` (no implicit unlimited spending).
4. **CIBA step-up**: scope config `step_up: ciba` (proposal §05) → before upstream, gateway calls AS
   backchannel endpoint (`authorization.ciba: {endpoint, token_endpoint, client_id, client_auth, poll_interval_s,
   timeout_s}`) with `login_hint` = token sub and `binding_message` rendered by the GATEWAY from a tool config
   template (`tools.*.approval_message: "예시레스토랑 {date} {party_size}인, 예약금 {deposit:,}원 결제"`) using
   validated args + service name — never agent-supplied free text. Poll until approved / denied / timeout.
   denied → 403 `aci_step_up_denied`; timeout → 401 `aci_step_up_required` (RFC 9470 style header
   `error="insufficient_user_authentication"`). Approval ref goes into the receipt `approval`.
   `CibaClient` is injectable; examples get a mock AS with auto-approve/deny switch.
5. **Denied receipts**: mutating tool calls blocked by limit / step-up denial produce a signed receipt with
   `result: "denied"` and `reason` (chained like others), returned in the error body as `receipt`.
6. Receipts gain `idempotency_key` and `approval` fields (proposal §09).

### Security review fixes (from docs/reviews/gateway-security-review-phase1.md) — CONTRACT CHANGES

- R1 (HIGH): strict JSON parsing (reject NaN/Infinity/overflow floats, lone surrogates → 400 `aci_bad_request`);
  compute `args_sha256` + amount BEFORE the upstream call; receipt failure after a mutation → usage
  `receipt_failed` + alarm log, never a bare 500. (gateway)
- R2: authority is derived from `public_base_url` (Host mismatch → 421 `aci_bad_request`); `authorization` becomes a
  REQUIRED covered component whenever the Authorization header is present (and `dpop` when present);
  `signature.require_nonce` defaults to **true**. (gateway; proposal §06 updated)
- R3/R4: mcp mode method allow-list: `initialize`, `ping`, `notifications/*` (as notifications only), `tools/list`,
  `tools/call` (with id). Id-less non-`notifications/*` messages → 400. Other methods → `-32601` unless mapped in
  config `methods: {"resources/read": "aci:read", ...}` (scope-checked, metered). (gateway)
- R5/R7: directory cache: stale-if-error ≤ 3600s past expiry then fail closed; 404/410 evict; bounded LRU
  (default 10k entries); per-origin + global fetch concurrency/rate limit; short negative cache; client sees only
  `directory_unavailable`, details logged. (ops; identity.py message part: gateway)
- R6: validate `arguments` against `input_schema` (jsonschema draft 2020-12, `additionalProperties: false` default)
  before policy/upstream → JSON-RPC `-32602`; `amount.value` must be a non-negative number. (gateway)
- R8: per-agent rate limit runs BEFORE nonce insertion; nonce capacity sized from config. (gateway + ops)
- R9: billable `tool_error` only for upstream 400/404/409/422 (configurable `metering.billable_http_status`) and
  JSON-RPC `-32602`; everything else `upstream_error`. (gateway: classification; ops: metering constants)
- R10: receipt chain append in one `BEGIN IMMEDIATE` transaction + `UNIQUE(prev)`. (ops)
- R11: upstream responses: byte cap (`upstream.max_response_bytes`, default 4 MiB) + total deadline
  (`asyncio.timeout`); SSE stops at the matching id. (gateway)
- Until DPoP lands: reject tokens carrying `cnf` presented as Bearer. (gateway)

### Phase-2 review fixes (from docs/reviews/gateway-security-review-phase2.md) — CONTRACT CHANGES

Each fix needs a regression test (port the matching PoC from secreview's `test_p2.py` and assert the FIXED behaviour).

- P1 (HIGH, gateway): classify upstream failures. **not_sent** = failure before the request left
  (`httpx.ConnectError`, `ConnectTimeout`, `PoolTimeout`, DNS/pinning errors) → `rar.release` + `idem_abort`
  (as today). **unknown** = anything after sending (`ReadTimeout`, `WriteTimeout`, `RemoteProtocolError`,
  total deadline, upstream 5xx, malformed/oversized response) → do NOT release RAR usage; store a FINAL idempotent
  response 502/504 `{"error":"aci_upstream_outcome_unknown"}` for the normal TTL (retries with the same key replay
  it, never re-execute); usage `upstream_unknown` + alarm log. Definite tool errors (billable 4xx / -32602) keep
  releasing. Gateway forwards header `Idempotency-Key: "<hex sha256(agent,user,key)>"` (sf-string) upstream so
  services can dedupe too. Replaces "Upstream timeout → idem_abort".
- P2 (MEDIUM, ops + gateway): `idem_begin(..., owner: str | None = None)`; both backends enforce
  `idempotency.max_keys_per_user` (default 1000) per owner (= user sub) → `IdemResult.state == "quota"` →
  gateway 429 `aci_rate_limited`. Gateway stores denied/limit responses with `idempotency.denied_ttl_s` (default 600).
- P3 (MEDIUM, gateway): config validation rejects a tool with `amount` or any scope having `step_up` unless
  `mutating: true`; `methods:` may not map a scope with `step_up`.
- P4 (MEDIUM, gateway): `_closed_schema` recursive over properties / patternProperties / items / prefixItems /
  $defs / allOf / anyOf / oneOf / not / if-then-else: every object schema without explicit `additionalProperties`
  gets `false`. Top-level schema must be `type: object` (config error otherwise).
- P5 (MEDIUM, gateway): RAR usage key = `rar:{grant_key}` where grant_key = token `grant_id` claim if present,
  else `sha256(JCS([iss, sub, client/agent id, detail]))` — NOT jti. TTL = until `valid_until` if set, else
  `authorization.rar_usage_ttl_s` (default 30 days). Text "usage counted per token jti" above is superseded.
- P6 (MEDIUM, ops): directory fetch budgets split: refresh of URLs with a previously verified cache entry uses a
  separate bucket (refresh never starved by unseen URLs); unseen URLs keep the global + per-origin limits. A
  throttle rejection is NOT negative-cached and serves the stale copy if `usable_stale`.
- P7 (LOW, gateway): `strict_loads` rejects integers with |n| > 2^53−1 → 400 `aci_bad_request` (I-JSON, RFC 7493).
- P8 (LOW, gateway; ops verifies both backends honour ttl): `idem_begin` ttl = in-flight ttl
  (`upstream.timeout_s + ciba.timeout_s + 60`); `idem_complete` sets the full TTL. `idem_complete` failure is
  logged (alarm) and the already-built response is still returned.
- P9 (LOW, gateway): CIBA anti-fatigue: at most 1 pending CIBA request per user (else 429 `aci_rate_limited` with
  `retry_after`), `authorization.ciba.max_per_minute` per user (default 5), 3 consecutive denials → 10 min
  cooldown (403 `aci_step_up_denied` without contacting the AS). State via StateStore.
- P10 (LOW, gateway): CIBA/AS failures → client message fixed `step_up_unavailable`; details only in logs.
- P11 (LOW, ops): `state.backend: memory` with workers > 1 (`WEB_CONCURRENCY` env or `--workers` in
  `python -m agentgw`) → refuse to start with a clear error, unless `dev.allow_memory_multiworker: true`.
- Phase-1 R6/R7 residuals are closed by P4/P6.
- Recheck N1–N6 (same report, "수정 확인 (재검토)"):
  - N1 (MEDIUM, gateway): ANY exception after `exec.run` starts → unknown (final outcome_unknown stored, no
    abort/release, ALARM). Metering/receipt-failed recording in `_success` wrapped: failure → ALARM log only,
    response still returned. Upstream parsers catch `RecursionError` → upstream_unknown.
  - N2 (LOW, gateway): httpx `connect`/`pool` timeouts strictly shorter than the total deadline
    (`min(5, deadline/2)`) so ConnectTimeout/PoolTimeout really classify as not_sent; test with a real pool wait.
  - N3 (MEDIUM, ops): memory idem table NEVER evicts entries holding a success (2xx / ok) response; evict only
    expired or denied/short-TTL entries, else `quota` (429). Incremental expiry (heap/OrderedDict), no O(n) per begin.
  - N4 (MEDIUM, ops): refresh budget per origin (bucket + concurrency 1 per origin) in addition to a global cap
    that cannot be exhausted by one origin; min cache TTL `max(max-age, 60)`; "known" only after a directory key
    has verified a request signature.
  - N5 (LOW, ops): memory backend takes an exclusive `fcntl.flock` on `<db path>.memory.lock` at startup; second
    process refuses to start (covers uvicorn/gunicorn workers). Document in README.
  - N6 (LOW, gateway): mcp JSON path checks `id == msg_id` and presence of `result` xor `error`, else
    upstream_unknown; release RAR only for a JSON-RPC `error` object.
  - Notes: cap CIBA `slow_down` interval and clip sleeps to the remaining deadline (gateway); README tip: use
    `unevaluatedProperties: false` with `allOf` compositions (gateway).

### Done criteria (phase 2)

cargo test + clippy clean; pytest ≥ 80% coverage with tests for every new error path; demo extended:
DPoP-bound token, Idempotency-Key replay returning the same receipt, CIBA approve + deny (denied receipt),
RAR over-limit rejection; `state.backend: redis` covered by fakeredis tests.

## Phase 3 — Signed key directory responses (Web Bot Auth directory draft) — CONTRACT

Goal: a key fetched from a `Signature-Agent` directory is trusted only if the directory RESPONSE carries a valid
HTTP Message Signature made with that same key (proof of possession; draft-meunier-http-message-signatures-directory).
Stops a compromised/misconfigured host or a cache from injecting keys the operator does not hold.

Wire format (directory response): `Content-Type: application/http-message-signatures-directory+json`, body JWKS;
headers `Signature-Input`/`Signature` with ONE member per key (labels arbitrary, e.g. `binding0`, `binding1`),
each covering exactly `("@authority";req)`, params `created`, `expires` (REQUIRED), `keyid` = RFC 7638
thumbprint, `alg="ed25519"`, `tag="http-message-signatures-directory"`. `@authority` = the authority of the
directory request URL (lowercase host[:non-default port]).

### rustcore (`core/`)
```python
def verify_directory_signatures(authority: str, signature_input: str, signature: str, jwks_json: str,
                                now: int, max_validity_s: int = 86400, clock_skew_s: int = 60) -> list[str]:
    """Return the thumbprints of JWKS keys that have a valid directory signature. Per member: covered components
    exactly ["@authority";req], tag == "http-message-signatures-directory", keyid matches a key in jwks,
    created <= now+skew, expires present and now <= expires, expires-created <=
    max_validity_s, Ed25519 signature valid. Invalid members are skipped (not an error); malformed headers /
    jwks -> AciCoreError(signature_malformed / jwk_malformed). Limits: <= 32 members."""
def sign_directory_response(authority: str, private_jwks_json: str, created: int, expires: int
                            ) -> tuple[str, str]   # (Signature-Input, Signature) one member per key; demo/tests
```
Signature base for `"@authority";req` = `"@authority";req: <authority>` + `@signature-params` line (RFC 9421 §2.4).
Add RFC-style tests (round trip, tamper, wrong tag, missing expires, expired, too-long validity, foreign keyid,
duplicate labels, >32 members).

### ops (`directory.py`, `directory_cache.py`)
- Config `directory: { require_signed_response: true (default), max_signature_validity_s: 86400 }`.
- After a successful fetch, call `verify_directory_signatures(authority_of(url), ...)`; keep ONLY verified keys.
  Zero verified keys → treat as invalid directory (`DirectoryUnavailable`, logged reason `unsigned_directory`;
  stale copy may still be served under existing stale-if-error rules). Cache TTL additionally capped at
  `min(expires) - now` of the verified signatures.
- `require_signed_response: false` keeps today's behaviour (log WARNING once per URL).
- Tests with signed/unsigned/partially-signed/expired directories, TTL cap.

### gateway (`examples/`, `identity.py`, docs)
- `examples/restaurant/agent_directory.py` serves the signed response (via `sign_directory_response`,
  expires = now+3600, re-signed per request); demo passes with `require_signed_response: true`.
- Demo adds a step: an unsigned directory (or one whose signature is from another key) → 401.
- README + gateway.yaml document the option. conftest StaticFetcher unaffected.
- Done: cargo test, pytest (≥80% cov), run_demo.sh exit 0.

## Team (herdr agents — talk directly with `herdr agent prompt <name> "<msg>"`, no --wait needed for FYI)

- `lead` (pane w1:pD): coordinator; owns proposal doc + this contract. Report milestones/blockers to lead.
- `rustcore`: owns `core/`. Must notify `gateway` and `lead` when `agentgw_core` is importable from `.venv`.
- `gateway`: owns `gateway/` and `examples/` (phase 2: minus the `ops` files). May request core API changes from `rustcore`.
- `ops` (phase 2): StateStore/Redis, directory DNS pinning, sqlite off-loop — see phase-2 ownership.
- `secreview` (phase 2): independent security reviewer of the gateway, read-only, reports to `lead`.
- `frontend` (phase 4): admin console SPA in `plugins/agentgw-admin/web/` only.

Phase 4 (observability, ConfigManager, plugin API, optional `agentgw-admin` console) is specified in
`docs/design/admin-console.md`. User-facing install/integration guides live in the proposal §17–§19.
