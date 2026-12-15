"""Type stubs for the Rust extension module `agentgw_core` (see docs/design/gateway-architecture.md)."""

__version__: str

class AciCoreError(ValueError):
    """Raised by all fallible functions. `code` is a stable machine-readable string.

    Codes: signature_malformed, signature_missing_component, signature_expired,
    signature_unknown_key, signature_unsupported_alg, signature_invalid,
    digest_malformed, digest_unsupported, jws_malformed, jws_unsupported_alg,
    jws_unknown_key, jws_invalid, plus jwk_malformed (bad JWK/JWKS input),
    json_malformed (canonical_json), invalid_argument (RateLimiter/NonceCache
    construction, bad `now`/`cost`), random_unavailable (OS RNG failure).
    """

    code: str

# --- RFC 9421 HTTP Message Signatures (Web Bot Auth profile) ---
def verify_http_signature(
    method: str,
    authority: str,
    path: str,
    query: str | None,
    headers: dict[str, str],
    signature_input: str,
    signature: str,
    jwks_json: str,
    now: int,
    max_age_s: int,
    required_components: list[str],
    label: str | None = None,
) -> dict[str, object]:
    """Verify an RFC 9421 signature (Ed25519; keyid = RFC 7638 thumbprint).

    Returns {"label": str, "keyid": str, "alg": str, "created": int,
    "expires": int | None, "nonce": str | None, "tag": str | None,
    "components": list[str]}. `components` holds covered component names
    without parameters (e.g. `"signature-agent";key="a"` -> "signature-agent").

    Supported components: @method @authority @path @query, lowercase header
    names, and header dictionary members via `;key="..."`. Header names in
    `headers` are lowercased; values are trimmed. Values containing CR/LF are
    rejected (signature_malformed). Limits: at most 64 covered components, nonce at most
    256 bytes, and header names must be unique case-insensitively (all signature_malformed).
    The tag is NOT enforced: check result["tag"] == "web-bot-auth" if you require it.
    """

def sign_http_signature(
    method: str,
    authority: str,
    path: str,
    query: str | None,
    headers: dict[str, str],
    components: list[str],
    private_jwk_json: str,
    created: int,
    expires: int | None,
    nonce: str | None,
    tag: str | None = "web-bot-auth",
    label: str = "sig1",
) -> tuple[str, str]:
    """Returns (signature_input_value, signature_value), e.g.
    ('sig1=("@method" ...);created=..;keyid="..";alg="ed25519";tag="web-bot-auth"', 'sig1=:...:').
    A component may be a bare name or SF form like '"signature-agent";key="agent1"'."""

# --- RFC 9449 DPoP ---
def verify_dpop_proof(
    proof: str,
    method: str,
    htu: str,
    now: int,
    max_age_s: int,
    access_token: str | None,
    expected_jkt: str | None,
    allowed_algs: list[str],
) -> dict[str, object]:
    """Run the RFC 9449 §4.3 checks. Returns {"jti": str, "jkt": str, "iat": int,
    "htm": str, "htu": str (the claim as sent), "nonce": str | None}.

    Checks: typ == "dpop+jwt"; header jwk is public-only, supported (Ed25519 / P-256)
    and fits alg; alg is in allowed_algs and in {EdDSA, ES256}; the signature verifies
    with the header jwk; htm == method; htu matches (scheme, host and path compared,
    case-insensitive scheme/host, default port ignored, query/fragment ignored);
    |now - iat| <= max_age_s; jti is 1..256 chars; if access_token: ath ==
    b64url(sha256(access_token)); if expected_jkt: jkt == expected_jkt.
    jti replay is NOT checked here; use a NonceCache / StateStore.
    Error codes: dpop_malformed, dpop_unsupported_alg, dpop_invalid_signature,
    dpop_claim_mismatch, dpop_expired, dpop_ath_mismatch, dpop_key_mismatch."""

def sign_dpop_proof(
    private_jwk_json: str,
    method: str,
    htu: str,
    iat: int,
    jti: str,
    access_token: str | None = None,
    nonce: str | None = None,
) -> str:
    """EdDSA DPoP proof (header jwk = public kty/crv/x). For tests, demo, and the SDK."""

# --- RFC 9530 Content-Digest ---
def content_digest(body: bytes) -> str:
    """'sha-256=:<base64>:'"""

def verify_content_digest(header: str, body: bytes) -> bool:
    """Every supported member (sha-256, sha-512) present must match; False on mismatch.
    Raises AciCoreError(digest_malformed | digest_unsupported)."""

# --- JWK / JWS (RFC 7515/7517/7638), algs: EdDSA (Ed25519), ES256 ---
def jwk_thumbprint(jwk_json: str) -> str: ...
def generate_ed25519_jwk(kid: str | None = None) -> str:
    """Private JWK JSON incl. "d"; kid defaults to the thumbprint."""

def public_jwk(private_jwk_json: str) -> str: ...
def jws_sign(payload: bytes, private_jwk_json: str, typ: str | None = None) -> str:
    """Compact JWS, alg EdDSA; header {"alg","kid"(JWK kid or thumbprint),"typ"?}."""

def jws_verify(token: str, jwks_json: str, allowed_algs: list[str]) -> tuple[str, bytes]:
    """Returns (protected_header_json, payload_bytes).

    Key choice: header kid present -> only JWKS keys with that kid (none ->
    jws_unknown_key); kid absent -> all keys whose type fits alg. "none" and
    algs outside allowed_algs ∩ {EdDSA, ES256} -> jws_unsupported_alg.
    `crit` headers are rejected (jws_malformed)."""

# --- Hashing / canonicalization ---
def canonical_json(json_text: str) -> str:
    """Exact RFC 8785 JCS: members sorted by UTF-16 code units, numbers as IEEE doubles
    in ECMAScript form (1e+21, 1e-7, -0 -> 0, integers > 2**53 rounded to the double),
    minimal string escaping. Raises AciCoreError("json_malformed") for invalid JSON,
    duplicate member names, lone surrogates, or numbers out of double range."""

def sha256_hex(data: bytes) -> str: ...
def sha256_b64url(data: bytes) -> str: ...

# --- Hot-path state (thread-safe, in-process) ---
class RateLimiter:
    """Token bucket per key; bounded, least-recently-used keys evicted."""

    def __init__(self, capacity: float, refill_per_sec: float, max_keys: int = 100_000) -> None: ...
    def check(self, key: str, now: float, cost: float = 1.0) -> tuple[bool, float, float]:
        """(allowed, retry_after_s, remaining_tokens); retry_after_s is inf if never satisfiable."""

    def __len__(self) -> int: ...

class NonceCache:
    """Replay protection for signature nonces. Keys are stored as 16-byte SHA-256 prefixes.

    Bounded and fail-closed: when full of unexpired entries, new keys are rejected
    (check_and_insert returns False) rather than evicting live nonces. Use
    ttl_s >= 2 * max_age_s, because `created` may be up to max_age_s in the future."""

    def __init__(self, ttl_s: int, max_entries: int = 1_000_000) -> None: ...
    def check_and_insert(self, key: str, now: int) -> bool:
        """True if new (accepted); False if replay or the cache is full."""

    def __len__(self) -> int: ...

# --- Signed key directory responses (draft-meunier-http-message-signatures-directory) ---

def verify_directory_signatures(
    authority: str,
    signature_input: str,
    signature: str,
    jwks_json: str,
    now: int,
    max_validity_s: int = 86400,
    clock_skew_s: int = 60,
) -> list[str]:
    """Return RFC 7638 thumbprints of JWKS keys with a valid directory signature
    (deduplicated, in Signature-Input member order).

    Per member: covered components exactly ("@authority";req), tag ==
    "http-message-signatures-directory", alg absent or "ed25519", keyid matches an
    Ed25519 key in jwks, created <= now + clock_skew_s, expires present and
    now <= expires, created <= expires, expires - created <= max_validity_s, and the
    Ed25519 signature over `"@authority";req: <authority>` + @signature-params is valid.
    Invalid members are skipped. `authority` is lowercased.

    Raises AciCoreError: signature_malformed (unparseable header, duplicate label,
    > 32 members), jwk_malformed (bad JWKS), invalid_argument (bad authority).
    """

def sign_directory_response(
    authority: str, private_jwks_json: str, created: int, expires: int
) -> tuple[str, str]:
    """Sign with every private Ed25519 key in the JWKS (1..32 keys).

    Returns (Signature-Input, Signature) with labels binding0, binding1, ... and params
    `("@authority";req);created=<int>;expires=<int>;keyid="<thumbprint>";alg="ed25519";
    tag="http-message-signatures-directory"`.
    Raises AciCoreError: invalid_argument (expires <= created, bad authority),
    jwk_malformed (non-Ed25519-private key, 0 or > 32 keys).
    """
