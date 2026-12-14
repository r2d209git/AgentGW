# ACI Gateway — Phase-1 Security Review

- Reviewer: `secreview` (read-only)
- Target: phase-1 snapshot `review-snapshot/` (`src/aci_gateway/*`, `tests/`, `gateway-architecture.md` as contract)
- Paths below are relative to `gateway/src/aci_gateway/` unless noted. Line numbers refer to the snapshot.
- Method: every path below was traced by hand. Findings marked **[repro]** were reproduced against the
  snapshot code (with the snapshot on `PYTHONPATH`, reusing `tests/conftest.py` fixtures). The script is
  `scratchpad/secreview-tmp/test_repro.py`; all 9 checks passed, so each behavior happens as described.

## Summary

| # | Sev | Title |
|---|-----|-------|
| 1 | HIGH | Mutating tool runs and is billed, but receipt issuance crashes (NaN / Infinity / lone surrogate in arguments) |
| 2 | MEDIUM | `@authority` not bound to the gateway, and Authorization not signed: a captured agent signature can be replayed at another ACI service (or, without a nonce, here) with any user token |
| 3 | MEDIUM | mcp mode: `tools/call` sent as a notification skips scope check, metering and receipts, and is forwarded upstream |
| 4 | MEDIUM | mcp mode: every non-`tools/*` method (resources/*, prompts/*, completion/*) forwarded with no scope gate |
| 5 | MEDIUM | Key directory: stale cached keys served forever on any fetch failure (incl. 404/410), so key revocation never takes effect |
| 6 | MEDIUM | `input_schema` is published but never enforced; arbitrary extra arguments reach the upstream (parameter pollution) and set the receipt `amount` |
| 7 | MEDIUM (only if `registered_only: false`) | Open-mode directory fetch: unauthenticated outbound fetches, unbounded cache, error-detail oracle on top of the known DNS-rebinding TOCTOU |
| 8 | LOW | One agent can fill the global NonceCache (fail-closed), so every nonce-signing agent gets `aci_signature_replay`; nonce is inserted before the agent rate limit |
| 9 | LOW | Billing misclassification: server-caused upstream errors billed as `tool_error` |
| 10 | LOW | Receipt hash chain forks when more than one process shares the sqlite DB |
| 11 | LOW | Upstream response bodies (REST and SSE) read with no size cap and no total deadline |

Counts: CRITICAL 0 · HIGH 1 · MEDIUM 6 · LOW 4.

Not reported as findings because the contract defers them (see the end): DPoP proof checks, DNS pinning.

---

## 1. HIGH — Mutating call executes and is billed, then receipt issuance throws (no receipt, 500) [repro]

**Where:** `tool_call.py:88-95` (upstream call and `meter.record(ok)` happen before `_with_receipt`),
`receipts.py:60-62` (`args_sha256`), `receipts.py:110-120`, `jsonrpc.py:33` (`json.loads` defaults).

**Root cause:** `json.loads` accepts the non-standard tokens `NaN`, `Infinity` and `1e999` (becomes `inf`),
and lone surrogate escapes (`"\ud800"`). The gateway only canonicalizes the arguments for `args_sha256`
after the upstream call has run and `ok` has been metered:
- `NaN` / `Infinity` → `json.dumps` writes `NaN`, and `aci_core.canonical_json` raises `AciCoreError("invalid JSON")`.
- A lone surrogate → `json.dumps(ensure_ascii=False)` → the PyO3 str→UTF-8 conversion raises `UnicodeEncodeError`.

Neither exception is handled, so the response is a generic 500.

**Scenario (mcp mode, reproduced):** an agent with `aci:purchase` sends
`tools/call reservation.create {"deposit": NaN}`. `McpUpstreamClient.forward` sends the body upstream
(`json.dumps` allows NaN by default, and Python and pydantic upstreams parse it). The upstream creates the
reservation. A usage row with `status=ok, price_krw=50` is written. Then `args_sha256` raises. The client
gets a 500, **no receipt is stored or returned, and the chain has a gap**. A client that retries after a
500 executes the mutation twice, and phase 2 adds no idempotency until it lands. The same happens with
`{"note":"\ud800"}`.
In rest mode the same input fails earlier (httpx refuses `inf` with `ValueError` / `UnicodeEncodeError`),
so nothing is mutated, but the result is still an unhandled 500 instead of `-32602`/400.

**Impact:** a compromised or misbehaving agent can perform mutating, billable actions with no signed receipt.
This defeats the non-repudiation and audit purpose of L3 receipts, and the phase-2 RAR limit, which reads
`amount` from the same arguments, can be defeated the same way.

**Fix:**
- Parse request bodies strictly, before any work:
  `json.loads(body, parse_constant=_reject)`, reject non-finite floats, and reject lone surrogates
  (round-trip `json.dumps(doc, ensure_ascii=False).encode("utf-8")` in `parse_message`) → 400 `aci_bad_request`.
- Compute `args_sha256` and `extract_amount` **before** the upstream call. Any failure then happens while
  nothing has executed yet.
- Treat a receipt-signing failure after a successful mutation as an alarmed internal error: still persist
  a usage row marked `receipt_failed`, and never a silent 500.

## 2. MEDIUM — Agent signatures are not bound to this gateway or to the user token [repro]

**Where:** `pipeline.py:94` (`authority` taken from the client `Host` header), `identity.py:16`
(`BASE_COMPONENTS` has no `authorization`), `config.py:74` (`require_nonce: False` default),
`__main__.py:20` (no TrustedHost check).

**Scenario A (cross-service, reproduced):** agent X is registered at service B. Agent X also talks to
service A, whose operator is malicious. Every request X sends to A carries a valid signature over
`@authority = a.example`. Within `max_age_s` (60 s), A's operator replays the request to gateway B with
`Host: a.example` and A's operator's own B user token. B computes `@authority` from that Host header, the
signature verifies, B's nonce cache has never seen the nonce, and the request runs as
`agent=https://x.example`. This gets past B's `registered_only` allow-list and pins billing, rate-limit
usage and receipts on agent X.
(Reproduced: signing with `authority="other-service.example"` and sending `Host: other-service.example` → 200.)

**Scenario B (same service, reproduced):** with the default `require_nonce: false`, one signed request
(any holder of a copy: a TLS-terminating proxy, logs, a CDN) can be replayed any number of times within
60 s, each time with a **different** `Authorization` header, because the token is not a covered component.
Reproduced: the same signature headers were accepted with tokens for `alice` and `mallory`. With a nonce,
the replay was rejected (401).

**Fix:**
- Derive the expected authority from `public_base_url` and either pass that to `verify_http_signature`
  or reject requests whose normalized Host differs from it (421/400). Do not trust `Host` blindly.
- Add `authorization` to the required components whenever the header is present. This binds the agent
  signature to the user token. Consider also checking token `act`/`client_id` against the agent id.
- Default `signature.require_nonce: true`.

## 3. MEDIUM — mcp mode: `tools/call` notification bypasses policy, metering and receipts [repro]

**Where:** `pipeline.py:115-118`.

```python
if msg.method == "tools/call" and not msg.is_notification:
    return await self._tools_call(...)
if self._d.mcp is not None:
    return await self._forward(msg, ctx, headers)   # <- notifications land here
```

**Scenario (reproduced):** a token holding only `aci:read` sends
`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"reservation.cancel","arguments":{...}}}`
with **no `id`**. The gateway answers 202 and forwards the message verbatim to the upstream MCP server. It
skips the scope check, the default-deny tool map (unconfigured tool names pass too), metering and the
receipt. Whether the upstream executes it depends on that server. The official SDKs drop it, but
hand-rolled or JSON-RPC-library servers often dispatch by `method` regardless of `id`. Either way, the
gateway, which is the policy enforcement point, is delegating that decision to the upstream.

**Fix:** in mcp mode only forward notifications whose method starts with `notifications/`. Reject any
other id-less message: drop it with 202 without forwarding, or answer 400.

## 4. MEDIUM — mcp mode: non-tool MCP methods forwarded with no scope gate [repro]

**Where:** `pipeline.py:117-118`, `pipeline.py:155-166`. The contract (§6) says "Others: forwarded in mcp
mode", which permits this, but it breaks the default-deny posture.

**Scenario (reproduced):** a token with `scope=""` (a valid user token with no ACI scopes) sends
`resources/read {"uri": ...}` and gets the upstream result (200). The same holds for `resources/list`,
`resources/templates/list`, `prompts/get`, `completion/complete`, `logging/setLevel`, and any custom method.
Everything an upstream MCP server exposes outside `tools/*` can be read or invoked by any authenticated
user and agent, unmetered.

**Fix:** use an explicit allow-list in mcp mode: lifecycle (`initialize`, `ping`, `notifications/*`)
and `tools/list` / `tools/call`. Return `-32601` for everything else unless the config maps the method to
a scope, for example `methods: {"resources/read": "aci:read"}`. Update the contract.

## 5. MEDIUM — Stale directory keys served forever, so key revocation is ineffective [repro]

**Where:** `directory.py:118-123`.

```python
except (httpx.HTTPError, DirectoryUnavailable, UnicodeDecodeError) as exc:
    if cached is not None:
        return cached.jwks_json          # no max-stale bound; 404/410 treated as transient
```

**Scenario (reproduced):** an agent operator finds a key compromise and takes the directory down, or makes
it return 404/410 or an empty response. Every gateway that has ever cached the directory keeps accepting
the compromised key **indefinitely**. Reproduced: 365 days later, with the directory returning 404, the
fetcher still serves the original keys. An attacker who holds the stolen key can keep it alive at every
gateway by DoSing the directory host. This is also not what the contract intends ("cache with max TTL 3600s").

**Fix:** bound stale use (stale-if-error ≤ e.g. 1 h past expiry, then fail closed). Treat 404/410 and a
valid-but-different document as authoritative: replace or evict the cache entry, and do not fall back to it.

## 6. MEDIUM — `input_schema` not enforced; arbitrary extra arguments forwarded upstream [repro]

**Where:** `tool_call.py:71-81`, `upstream/rest.py:80-86`, `receipts.py:39-49`.

`tool.input_schema` is published in `tools/list` but never validated. Every argument that does not fill a
path template becomes a query parameter (GET/DELETE) or a JSON body field.

**Scenario (reproduced):** `tools/call reservation.search {"date":"2026-12-24","user_id":"victim","admin":true}`
→ upstream `GET /reservations/availability?date=2026-12-24&user_id=victim&admin=true`. Any upstream
parameter that the operator did not mean to expose through ACI is now reachable by agents. Examples:
`user_id`, `status`, `price`, `include_deleted`, or an override of the identity the upstream would
otherwise take from `X-ACI-User`. This is the classic mass-assignment problem the gateway is positioned
to stop.
The receipt `amount` comes from `/deposit` with no type check, so it can be an object, a string or a
negative number. If the upstream charges from a different field than the configured pointer, the receipt
amount, and later the RAR limit, can disagree with what was actually charged.

**Fix:** validate `arguments` against `input_schema` (jsonschema, draft 2020-12) before the policy and
upstream steps. Make tool schemas default to `additionalProperties: false`. Require the `amount.value`
target to be a non-negative number (or a decimal string) when `amount` is configured.

## 7. MEDIUM (open mode only) — Pre-auth directory fetching: unbounded cache, amplification, oracle

Applies when `agents.registered_only: false`, which the manifest advertises as a supported mode. The default
config (`true`) is not affected, because `_check_registered` runs before the fetch.

**Where:** `directory.py:110,124` (cache `dict` without a size limit), `identity.py:96-97` (fetch runs before
any signature check and before the agent rate limit), `identity.py:136-138` and `directory.py:123`
(the exception text is returned to the client).

**Scenario:** an unauthenticated client sends requests whose `Signature-Agent` is
`https://attacker.example/<random>`. Each request causes the gateway to make an outbound HTTPS fetch of up
to 3 s and 64 KiB. Each attacker URL that returns valid JWKS is cached forever, so memory grows without
bound. Nothing throttles this, because `agent_limiter` runs only after verification. Combined with the
known DNS-rebinding TOCTOU (`directory.py:93`, resolved check, then httpx re-resolves), the attacker can
point the fetch at internal addresses. The 401 body's `message` (`cannot fetch key directory: directory
returned HTTP 404` / connection errors) then works as an internal port and service oracle.

**Fix:** use a bounded LRU cache and a global plus per-origin fetch concurrency limit and rate limit, and
negative-cache failures briefly. Return a fixed message (`directory_unavailable`) and log the detail
server-side. Land the planned IP pinning (phase-2 `ops`).

## 8. LOW — NonceCache can be filled by one agent (global fail-closed DoS)

**Where:** `identity.py:88-89,157` (one shared `NonceCache`, default `max_entries=1_000_000`, TTL
`max(2*max_age,60)=120s`), `pipeline.py:100-101` (`_check_nonce` runs inside `verify`, **before**
`agent_limiter.check`). The core cache fails closed when full (`core/aci-core/src/nonce.rs:78`).

**Scenario:** one validly signed agent sends about 8.3k req/s with unique nonces. Responses past its RPM
budget are 429, but each nonce has already been inserted. The cache fills, and every other agent that uses
nonces gets `aci_signature_replay` until the entries expire. The registered-only default limits who can do
this, and the request rate needed is high, which is why this is LOW.

**Fix:** apply the per-agent rate limit before inserting the nonce, or give each agent its own nonce budget.
Size `max_entries` from `rpm_per_agent × agents × ttl`.

## 9. LOW — Server-caused upstream errors billed as `tool_error`

**Where:** `tool_call.py:88-91`, `upstream/rest.py:93-96`, `metering.py:16`.

- mcp mode: *any* upstream JSON-RPC error (`-32603` internal error, `-32601`) and an upstream 202 for a
  request with an id (the message becomes `{}`) are recorded as `tool_error`, which is **billable**.
- rest mode: every 4xx is `tool_error`, including upstream 401/403 (gateway↔upstream auth misconfiguration),
  404 on a misconfigured path, and 429 (upstream overload).

The contract bills only agent-caused input errors, so users and agents are charged for service-side failures.
**Fix:** bill only 400/404/409/422-type input errors (configurable), and only JSON-RPC `-32602` from an
upstream MCP server. Treat everything else as `upstream_error`.

## 10. LOW — Receipt chain forks with more than one process

**Where:** `receipts.py:86,112-120` (`asyncio.Lock` per process), `storage.py:23-29` (no uniqueness on `prev`).
Running `uvicorn --workers N` (or two instances) against the same `db_path`: two workers read the same
`last_receipt_jws()` and both insert receipts with the same `prev`. The chain turns into a tree, and nothing
detects it. The contract says "per gateway instance", but nothing prevents sharing the DB.
**Fix:** do the read and insert in a single `BEGIN IMMEDIATE` transaction, add `UNIQUE(prev)`, or include
an instance id in the chain and refuse to start when another process holds the DB lock.

## 11. LOW — Upstream responses read without size cap or total deadline

**Where:** `upstream/mcp.py:86` (`resp.text` on `text/event-stream`), `upstream/rest.py:88-95`.
httpx `timeout=` limits each read, not the whole response. An upstream SSE stream that keeps sending
keep-alive comments or progress notifications and never sends the response holds the request open
indefinitely and buffers everything in memory. The same applies to a very large REST body. The upstream is
semi-trusted, so this is LOW.
**Fix:** stream with a byte cap (e.g. 4 MiB), stop as soon as the matching `id` response arrives, and wrap the
call in `asyncio.timeout(cfg.timeout_s)`.

---

## Deferred by contract / hardening notes (not counted)

- **DPoP** (`tokens.py:80-87`): `DPoP <tok>` is accepted as a bearer token without a proof, and tokens
  carrying `cnf.jkt` are accepted as plain bearer tokens. Phase 2 fixes this. Until then, consider rejecting
  tokens that carry `cnf` so that sender-constrained tokens are never downgraded.
- **DNS rebinding** (`directory.py:93`): known TODO, assigned to `ops` in phase 2. It raises #7 to the full
  SSRF class in open mode.
- **`X-ACI-*` trust:** the upstream trusts these headers without verifying them. Client copies are *not*
  passed through (only `mcp-session-id`, `mcp-protocol-version` and `last-event-id` are; checked in
  `upstream/mcp.py:61-62`), which is correct. Deployments must make the upstream reachable only from the
  gateway. Document this, or sign the identity headers (e.g. a gateway HTTP signature or mTLS).
- **Checked and found OK:** path templating (`rest.py:21-34`, `quote(safe="")` and `.`/`..` rejection, so
  no traversal); SQL (fully parameterized); token `iss`/`aud`/`exp`/`nbf`/`typ`/`alg` (alg allow-list
  enforced in the core; `exp` required); the `web-bot-auth` tag check; required `content-digest` when a
  body is present; the body limit (declared and streamed); no redirects on directory or AS fetches;
  `tools/list` filtering in both modes; scopes required on `tools/call` with an id; error bodies do not leak
  stack traces (apart from the directory-message point in #7).
