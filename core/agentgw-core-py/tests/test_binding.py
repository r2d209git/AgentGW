"""Binding tests for the `agentgw_core` extension module (run with the shared venv's pytest)."""

import json
import threading

import agentgw_core
import pytest

BODY = b'{"hello": "world"}'
COMPONENTS = ["@method", "@authority", "@path", "signature-agent", "content-digest"]
REQUIRED = ["@method", "@authority", "@path", "signature-agent"]


@pytest.fixture()
def keypair():
    private = agentgw_core.generate_ed25519_jwk()
    jwks = json.dumps({"keys": [json.loads(agentgw_core.public_jwk(private))]})
    return private, jwks


def _headers():
    return {"signature-agent": '"https://agent.example"', "content-digest": agentgw_core.content_digest(BODY)}


def _sign(private, created=1000, expires=None, nonce=None, **kw):
    return agentgw_core.sign_http_signature(
        "POST", "gw.example", "/mcp", None, _headers(), COMPONENTS, private, created, expires, nonce, **kw
    )


def _verify(si, sig, jwks, now=1000, headers=None, path="/mcp", **kw):
    return agentgw_core.verify_http_signature(
        "POST", "gw.example", path, None, headers or _headers(), si, sig, jwks, now, 60, REQUIRED, **kw
    )


def _code(fn, *args, **kwargs):
    with pytest.raises(agentgw_core.AciCoreError) as info:
        fn(*args, **kwargs)
    assert isinstance(info.value, ValueError)
    return info.value.code


def test_http_signature_roundtrip(keypair):
    private, jwks = keypair
    si, sig = _sign(private, expires=1300, nonce="n-1")
    assert si.startswith('sig1=("@method" "@authority" "@path" "signature-agent" "content-digest");created=1000;')
    assert sig.startswith("sig1=:") and sig.endswith(":")
    result = _verify(si, sig, jwks, now=1010)
    assert result == {
        "label": "sig1",
        "keyid": agentgw_core.jwk_thumbprint(private),
        "alg": "ed25519",
        "created": 1000,
        "expires": 1300,
        "nonce": "n-1",
        "tag": "web-bot-auth",
        "components": COMPONENTS,
    }


def test_header_names_are_case_insensitive(keypair):
    private, jwks = keypair
    si, sig = _sign(private)
    upper = {k.title(): v for k, v in _headers().items()}
    assert _verify(si, sig, jwks, headers=upper)["label"] == "sig1"


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda si, sig, kw: kw.update(path="/other"), "signature_invalid"),
        (lambda si, sig, kw: kw.update(now=2000), "signature_expired"),
        (lambda si, sig, kw: kw.update(jwks=json.dumps({"keys": []})), "signature_unknown_key"),
        (lambda si, sig, kw: kw.update(si=si.replace('alg="ed25519"', 'alg="hmac-sha256"')), "signature_unsupported_alg"),
        (lambda si, sig, kw: kw.update(si="sig1=("), "signature_malformed"),
        (lambda si, sig, kw: kw.update(headers={"signature-agent": '"https://agent.example"'}), "signature_missing_component"),
    ],
)
def test_http_signature_errors(keypair, mutate, code):
    private, jwks = keypair
    si, sig = _sign(private)
    kw = {"si": si, "sig": sig, "jwks": jwks}
    mutate(si, sig, kw)
    assert _code(_verify, kw.pop("si"), kw.pop("sig"), kw.pop("jwks"), **kw) == code


def test_required_component_not_covered(keypair):
    private, jwks = keypair
    si, sig = agentgw_core.sign_http_signature(
        "POST", "gw.example", "/mcp", None, _headers(), ["@method"], private, 1000, None, None
    )
    assert _code(_verify, si, sig, jwks) == "signature_missing_component"


def test_label_and_dictionary_member_component(keypair):
    private, jwks = keypair
    headers = {"signature-agent": 'agent1="https://agent.example"'}
    components = ["@method", "@authority", "@path", '"signature-agent";key="agent1"']
    si, sig = agentgw_core.sign_http_signature(
        "POST", "gw.example", "/mcp", "x=1", headers, components, private, 1000, None, None, tag=None, label="agent1"
    )
    res = agentgw_core.verify_http_signature(
        "POST", "gw.example", "/mcp", "x=1", headers, si, sig, jwks, 1000, 60, REQUIRED, label="agent1"
    )
    assert res["label"] == "agent1" and res["tag"] is None


def test_content_digest():
    assert agentgw_core.content_digest(BODY) == "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
    assert agentgw_core.verify_content_digest(agentgw_core.content_digest(BODY), BODY) is True
    assert agentgw_core.verify_content_digest(agentgw_core.content_digest(BODY), b"x") is False
    assert _code(agentgw_core.verify_content_digest, "sha-256=", BODY) == "digest_malformed"
    assert _code(agentgw_core.verify_content_digest, "md5=:AAAA:", BODY) == "digest_unsupported"


def test_jwk_helpers():
    private = agentgw_core.generate_ed25519_jwk(kid="k1")
    parsed = json.loads(private)
    assert parsed["kid"] == "k1" and "d" in parsed
    public = json.loads(agentgw_core.public_jwk(private))
    assert "d" not in public and public["x"] == parsed["x"]
    rfc8037 = '{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}'
    assert agentgw_core.jwk_thumbprint(rfc8037) == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    assert _code(agentgw_core.jwk_thumbprint, "{}") == "jwk_malformed"


def test_jws_roundtrip_and_errors(keypair):
    private, jwks = keypair
    token = agentgw_core.jws_sign(b'{"rid":"r1"}', private, typ="aci-receipt+jwt")
    header, payload = agentgw_core.jws_verify(token, jwks, ["EdDSA", "ES256"])
    assert json.loads(header) == {"alg": "EdDSA", "kid": json.loads(private)["kid"], "typ": "aci-receipt+jwt"}
    assert payload == b'{"rid":"r1"}' and isinstance(payload, bytes)
    assert _code(agentgw_core.jws_verify, token, jwks, ["ES256"]) == "jws_unsupported_alg"
    assert _code(agentgw_core.jws_verify, "a.b", jwks, ["EdDSA"]) == "jws_malformed"
    other = json.dumps({"keys": [json.loads(agentgw_core.public_jwk(agentgw_core.generate_ed25519_jwk()))]})
    assert _code(agentgw_core.jws_verify, token, other, ["EdDSA"]) == "jws_unknown_key"
    h, p, s = token.split(".")
    assert _code(agentgw_core.jws_verify, f"{h}.{p}x.{s}", jwks, ["EdDSA"]) in {"jws_invalid", "jws_malformed"}
    assert _code(agentgw_core.jws_verify, f"{h}.{p}.{s[:-2]}AA", jwks, ["EdDSA"]) == "jws_invalid"
    # alg "none" is rejected even if listed.
    none = "eyJhbGciOiJub25lIn0.e30."
    assert _code(agentgw_core.jws_verify, none, jwks, ["none"]) == "jws_unsupported_alg"


def test_hashing_and_canonical_json():
    assert agentgw_core.canonical_json('{"b": 1, "a": [1, {"d": 2, "c": 3}]}') == '{"a":[1,{"c":3,"d":2}],"b":1}'
    # RFC 8785: numbers are doubles serialized the ECMAScript way.
    assert agentgw_core.canonical_json("12345678901234567890") == "12345678901234567000"
    assert agentgw_core.canonical_json("[-0, 1.0, 1e21, 1e-7, 333333333.33333329]") == "[0,1,1e+21,1e-7,333333333.3333333]"
    assert _code(agentgw_core.canonical_json, '{"a":1,"a":2}') == "json_malformed"
    assert _code(agentgw_core.canonical_json, "1e400") == "json_malformed"


def test_canonical_json_sorts_by_utf16_code_units():
    b = chr(92)  # backslash, built at runtime so the escapes stay escapes
    keys = [b + "u20ac", b + "r", b + "ud83d" + b + "ude00", b + "ufb33", "1"]
    text = "{" + ",".join(f'"{k}":{i}' for i, k in enumerate(keys)) + "}"
    out = agentgw_core.canonical_json(text)
    order = [b + "r", "1", chr(0x20AC), chr(0x1F600), chr(0xFB33)]
    positions = [out.index(f'"{k}":') for k in order]
    assert positions == sorted(positions), out
    assert _code(agentgw_core.canonical_json, "{oops") == "json_malformed"
    assert agentgw_core.sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert agentgw_core.sha256_b64url(b"abc") == "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0"


def test_rate_limiter():
    rl = agentgw_core.RateLimiter(2, 1.0)
    assert rl.check("a", 0.0) == (True, 0.0, 1.0)
    assert rl.check("a", 0.0)[0] is True
    allowed, retry, remaining = rl.check("a", 0.0)
    assert (allowed, retry, remaining) == (False, 1.0, 0.0)
    assert rl.check("a", 1.0)[0] is True
    assert rl.check("big", 0.0, cost=5)[1] == float("inf")
    assert len(rl) == 2
    assert _code(agentgw_core.RateLimiter, 0, 1.0) == "invalid_argument"
    bounded = agentgw_core.RateLimiter(1, 0.0, max_keys=3)
    for i in range(10):
        bounded.check(f"k{i}", 0.0)
    assert len(bounded) == 3


def test_nonce_cache_replay():
    cache = agentgw_core.NonceCache(60)
    assert cache.check_and_insert("kid:n1", 1000) is True
    assert cache.check_and_insert("kid:n1", 1059) is False
    assert cache.check_and_insert("kid:n1", 1060) is True
    small = agentgw_core.NonceCache(60, max_entries=2)
    assert [small.check_and_insert(f"n{i}", 0) for i in range(4)] == [True, True, False, False]
    assert len(small) == 2
    assert _code(agentgw_core.NonceCache, 0) == "invalid_argument"


def test_thread_safety_with_gil_released(keypair):
    private, jwks = keypair
    si, sig = _sign(private)
    cache = agentgw_core.NonceCache(60)
    accepted, errors = [], []

    def worker():
        try:
            for i in range(200):
                _verify(si, sig, jwks)
                if cache.check_and_insert(f"n{i}", 1000):
                    accepted.append(i)
        except Exception as exc:  # pragma: no cover - surfaced via assertion below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert sorted(accepted) == list(range(200))


def test_duplicate_header_names_rejected(keypair):
    private, jwks = keypair
    si, sig = _sign(private)
    headers = {**_headers(), "Signature-Agent": '"https://evil.example"'}
    assert _code(_verify, si, sig, jwks, headers=headers) == "signature_malformed"


def test_nonce_cache_fails_closed_when_full():
    cache = agentgw_core.NonceCache(60, max_entries=2)
    assert cache.check_and_insert("a", 0) and cache.check_and_insert("b", 0)
    assert cache.check_and_insert("c", 0) is False
    assert cache.check_and_insert("c", 60) is True


HTU = "https://gw.example/mcp"


def test_dpop_roundtrip():
    private = agentgw_core.generate_ed25519_jwk()
    jkt = agentgw_core.jwk_thumbprint(private)
    proof = agentgw_core.sign_dpop_proof(private, "POST", HTU, 1000, "jti-1", access_token="tok", nonce="n")
    res = agentgw_core.verify_dpop_proof(proof, "POST", HTU + "?q=1", 1010, 60, "tok", jkt, ["EdDSA", "ES256"])
    assert res == {"jti": "jti-1", "jkt": jkt, "iat": 1000, "htm": "POST", "htu": HTU, "nonce": "n"}
    bare = agentgw_core.sign_dpop_proof(private, "POST", HTU, 1000, "jti-2")
    assert agentgw_core.verify_dpop_proof(bare, "POST", HTU, 1000, 60, None, None, ["EdDSA"])["nonce"] is None


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"method": "GET"}, "dpop_claim_mismatch"),
        ({"htu": "https://other.example/mcp"}, "dpop_claim_mismatch"),
        ({"now": 2000}, "dpop_expired"),
        ({"access_token": "other"}, "dpop_ath_mismatch"),
        ({"expected_jkt": "nope"}, "dpop_key_mismatch"),
        ({"allowed_algs": ["ES256"]}, "dpop_unsupported_alg"),
        ({"proof": "a.b"}, "dpop_malformed"),
    ],
)
def test_dpop_errors(kwargs, code):
    private = agentgw_core.generate_ed25519_jwk()
    args = {
        "proof": agentgw_core.sign_dpop_proof(private, "POST", HTU, 1000, "j", access_token="tok"),
        "method": "POST",
        "htu": HTU,
        "now": 1000,
        "max_age_s": 60,
        "access_token": "tok",
        "expected_jkt": agentgw_core.jwk_thumbprint(private),
        "allowed_algs": ["EdDSA"],
    }
    args.update(kwargs)
    assert _code(agentgw_core.verify_dpop_proof, **args) == code


def test_dpop_tampered_signature_and_bad_key():
    private = agentgw_core.generate_ed25519_jwk()
    proof = agentgw_core.sign_dpop_proof(private, "POST", HTU, 1000, "j")
    header, payload, sig = proof.split(".")
    # Flip a char in the middle: the tail of an Ed25519 signature is often already "AA"
    # (S < 2^253), so overwriting the last two chars did not always change it.
    mid = len(sig) // 2
    bad = f"{header}.{payload}.{sig[:mid]}{'B' if sig[mid] == 'A' else 'A'}{sig[mid + 1:]}"
    assert _code(agentgw_core.verify_dpop_proof, bad, "POST", HTU, 1000, 60, None, None, ["EdDSA"]) == "dpop_invalid_signature"
    assert _code(agentgw_core.sign_dpop_proof, "{}", "POST", HTU, 1, "j") == "jwk_malformed"
