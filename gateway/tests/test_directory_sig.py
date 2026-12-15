"""Phase 3: signed key directory responses (keep only keys with a valid directory signature)."""

from __future__ import annotations

import json
from typing import Any

import agentgw_core
import httpx
import pytest

from agentgw.directory import DirectoryUnavailable, HttpKeyDirectoryFetcher
from agentgw.directory_sig import (
    DirectoryConfig,
    UnsignedDirectory,
    _min_expires,
    authority_of,
    verify_signed_jwks,
)
from conftest import T0, FakeClock

URL = "https://agent.example/.well-known/http-message-signatures-directory"
HAS_CORE = hasattr(agentgw_core, "verify_directory_signatures") and hasattr(
    agentgw_core, "sign_directory_response"
)


def _keys(n: int) -> tuple[list[str], list[dict[str, Any]], list[str]]:
    privs = [agentgw_core.generate_ed25519_jwk() for _ in range(n)]
    pubs = [json.loads(agentgw_core.public_jwk(k)) for k in privs]
    thumbs = [agentgw_core.jwk_thumbprint(json.dumps(p)) for p in pubs]
    return privs, pubs, thumbs


def _sig_input(thumbs: list[str], created: int, expires: int) -> str:
    return ", ".join(
        f'binding{i}=("@authority";req);created={created};expires={expires};keyid="{t}";'
        f'alg="ed25519";tag="http-message-signatures-directory"'
        for i, t in enumerate(thumbs)
    )


@pytest.fixture
def fake_core(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Stand-in for agentgw_core.verify_directory_signatures: Signature header lists the valid keyids."""
    calls: list[dict[str, Any]] = []

    def verify(authority: str, sig_input: str, sig: str, jwks: str, now: int,
               max_validity_s: int = 86400, clock_skew_s: int = 60) -> list[str]:
        calls.append({"authority": authority, "now": now, "max_validity_s": max_validity_s})
        if sig == "malformed":
            raise agentgw_core.AciCoreError("signature_malformed")  # type: ignore[call-arg]
        return [k for k in sig.split(",") if k]

    monkeypatch.setattr(agentgw_core, "verify_directory_signatures", verify, raising=False)
    return calls


def _fetcher(handler: Any, **kw: Any) -> tuple[HttpKeyDirectoryFetcher, FakeClock]:
    async def resolve(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    clock = FakeClock()
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return HttpKeyDirectoryFetcher(client, clock=clock, resolver=resolve, **kw), clock


def _response(pubs: list[dict[str, Any]], sig_input: str | None, sig: str | None,
              max_age: int = 300) -> httpx.Response:
    headers = {"cache-control": f"max-age={max_age}",
               "content-type": "application/http-message-signatures-directory+json"}
    if sig_input is not None and sig is not None:
        headers.update({"signature-input": sig_input, "signature": sig})
    return httpx.Response(200, text=json.dumps({"keys": pubs}), headers=headers)


def test_config_and_authority() -> None:
    assert DirectoryConfig().require_signed_response is True
    assert DirectoryConfig().max_signature_validity_s == 86400
    with pytest.raises(ValueError):
        DirectoryConfig(max_signature_validity_s=0)
    with pytest.raises(ValueError):
        DirectoryConfig(max_signature_validity_s=8 * 86400)
    with pytest.raises(ValueError):
        DirectoryConfig(unknown=1)  # type: ignore[call-arg]
    assert authority_of("https://Agent.Example:443/d") == "agent.example"
    assert authority_of("https://agent.example:8443/d") == "agent.example:8443"
    assert authority_of("http://agent.example:80/d") == "agent.example"
    assert authority_of("http://[::1]:8080/d") == "[::1]:8080"


def test_min_expires_only_counts_verified_members() -> None:
    si = (_sig_input(["k1"], 1, 500) + ", " + _sig_input(["k2"], 1, 300).replace("binding0", "b9"))
    assert _min_expires(si, {"k1"}) == 500
    assert _min_expires(si, {"k1", "k2"}) == 300
    assert _min_expires(si, set()) is None


async def test_fully_signed_directory_kept_and_ttl_capped(fake_core: list[dict[str, Any]]) -> None:
    _, pubs, thumbs = _keys(2)
    now = int(T0)
    si = _sig_input(thumbs, now, now + 120)
    fetcher, clock = _fetcher(lambda _r: _response(pubs, si, ",".join(thumbs), max_age=3600))
    doc = json.loads(await fetcher.fetch(URL))
    assert len(doc["keys"]) == 2
    assert fake_core[0]["authority"] == "agent.example" and fake_core[0]["now"] == now
    clock.now += 119
    await fetcher.fetch(URL)
    assert len(fake_core) == 1  # still cached
    clock.now += 2  # past the signature expiry (cap), although max-age was 3600
    await fetcher.fetch(URL)
    assert len(fake_core) == 2


async def test_partially_signed_directory_keeps_only_verified_keys(
    fake_core: list[dict[str, Any]],
) -> None:
    _, pubs, thumbs = _keys(3)
    si = _sig_input(thumbs, int(T0), int(T0) + 3600)
    fetcher, _ = _fetcher(lambda _r: _response(pubs, si, thumbs[1]))
    doc = json.loads(await fetcher.fetch(URL))
    assert [agentgw_core.jwk_thumbprint(json.dumps(k)) for k in doc["keys"]] == [thumbs[1]]


@pytest.mark.parametrize("sig_input,sig", [(None, None), ("x", ""), ("x", "malformed")])
async def test_unsigned_directory_rejected(
    fake_core: list[dict[str, Any]], caplog: pytest.LogCaptureFixture,
    sig_input: str | None, sig: str | None,
) -> None:
    _, pubs, _ = _keys(1)
    fetcher, _ = _fetcher(lambda _r: _response(pubs, sig_input, sig))
    with pytest.raises(DirectoryUnavailable) as exc:
        await fetcher.fetch(URL)
    assert str(exc.value) == "directory_unavailable"  # generic for clients
    assert "unsigned_directory" in caplog.text
    assert fetcher._cache.recently_failed(URL, fetcher._clock())  # negative-cached


async def test_unsigned_refresh_serves_stale_signed_copy(fake_core: list[dict[str, Any]]) -> None:
    _, pubs, thumbs = _keys(1)
    state = {"signed": True}
    si = _sig_input(thumbs, int(T0), int(T0) + 86400)

    def handler(_r: httpx.Request) -> httpx.Response:
        return _response(pubs, si, thumbs[0]) if state["signed"] else _response(pubs, None, None)

    fetcher, clock = _fetcher(handler)
    good = await fetcher.fetch(URL)
    state["signed"] = False
    clock.now += 301
    assert await fetcher.fetch(URL) == good  # stale-if-error rules still apply
    clock.now += 3600 + 1
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch(URL)


async def test_signature_from_foreign_key_rejected(fake_core: list[dict[str, Any]]) -> None:
    _, pubs, _ = _keys(1)
    _, _, foreign = _keys(1)
    si = _sig_input(foreign, int(T0), int(T0) + 3600)
    fetcher, _ = _fetcher(lambda _r: _response(pubs, si, foreign[0]))
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch(URL)


async def test_signing_optional_warns_once(caplog: pytest.LogCaptureFixture) -> None:
    _, pubs, _ = _keys(1)
    fetcher, clock = _fetcher(
        lambda _r: _response(pubs, None, None, max_age=60),
        directory=DirectoryConfig(require_signed_response=False),
    )
    await fetcher.fetch(URL)
    clock.now += 61
    await fetcher.fetch(URL)
    assert caplog.text.count("NOT required") == 1


async def test_max_validity_passed_to_core(fake_core: list[dict[str, Any]]) -> None:
    _, pubs, thumbs = _keys(1)
    si = _sig_input(thumbs, int(T0), int(T0) + 600)
    fetcher, _ = _fetcher(
        lambda _r: _response(pubs, si, thumbs[0]),
        directory=DirectoryConfig(max_signature_validity_s=900),
    )
    await fetcher.fetch(URL)
    assert fake_core[0]["max_validity_s"] == 900


def test_verify_signed_jwks_direct(fake_core: list[dict[str, Any]]) -> None:
    _, pubs, thumbs = _keys(1)
    jwks = json.dumps({"keys": pubs})
    with pytest.raises(UnsignedDirectory):
        verify_signed_jwks(URL, jwks, {}, int(T0), DirectoryConfig())
    out, cap = verify_signed_jwks(
        URL, jwks, {"signature-input": "b=();keyid=\"x\"", "signature": thumbs[0]},
        int(T0), DirectoryConfig(),
    )
    assert json.loads(out)["keys"] == pubs and cap is None  # no parsable expires -> no cap


# --- real agentgw_core round trip (enabled once rustcore's functions are in the venv) -------------


@pytest.mark.skipif(not HAS_CORE, reason="agentgw_core.sign_directory_response not built yet")
async def test_real_signed_directory_round_trip() -> None:
    privs, pubs, thumbs = _keys(2)
    now = int(T0)

    def handler(req: httpx.Request) -> httpx.Response:
        authority = req.headers["host"]
        si, sig = agentgw_core.sign_directory_response(
            authority, json.dumps({"keys": [json.loads(privs[0])]}), now, now + 3600
        )
        return _response(pubs, si, sig)

    fetcher, _ = _fetcher(handler)
    doc = json.loads(await fetcher.fetch(URL))
    assert [agentgw_core.jwk_thumbprint(json.dumps(k)) for k in doc["keys"]] == [thumbs[0]]


@pytest.mark.skipif(not HAS_CORE, reason="agentgw_core.sign_directory_response not built yet")
async def test_real_signature_for_other_authority_rejected() -> None:
    privs, pubs, _ = _keys(1)
    now = int(T0)
    si, sig = agentgw_core.sign_directory_response(
        "evil.example", json.dumps({"keys": [json.loads(privs[0])]}), now, now + 3600
    )
    fetcher, _ = _fetcher(lambda _r: _response(pubs, si, sig))
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch(URL)


def _signed_handler(privs: list[str], pubs: list[dict[str, Any]], created: int, expires: int,
                    max_age: int = 300) -> Any:
    def handler(req: httpx.Request) -> httpx.Response:
        si, sig = agentgw_core.sign_directory_response(
            req.headers["host"], json.dumps({"keys": [json.loads(p) for p in privs]}),
            created, expires,
        )
        return _response(pubs, si, sig, max_age=max_age)
    return handler


@pytest.mark.skipif(not HAS_CORE, reason="agentgw_core.sign_directory_response not built yet")
async def test_real_expired_or_too_long_signature_rejected() -> None:
    privs, pubs, _ = _keys(1)
    now = int(T0)
    expired, _ = _fetcher(_signed_handler(privs, pubs, now - 7200, now - 3600))
    with pytest.raises(DirectoryUnavailable):
        await expired.fetch(URL)
    too_long, _ = _fetcher(_signed_handler(privs, pubs, now, now + 2 * 86400))
    with pytest.raises(DirectoryUnavailable):
        await too_long.fetch(URL)
    allowed, _ = _fetcher(
        _signed_handler(privs, pubs, now, now + 2 * 86400),
        directory=DirectoryConfig(max_signature_validity_s=3 * 86400),
    )
    assert json.loads(await allowed.fetch(URL))["keys"] == pubs


@pytest.mark.skipif(not HAS_CORE, reason="agentgw_core.sign_directory_response not built yet")
async def test_real_ttl_capped_at_signature_expiry_and_resigned() -> None:
    privs, pubs, _ = _keys(1)
    now = int(T0)
    calls: list[int] = []
    inner = _signed_handler(privs, pubs, now, now + 90, max_age=3600)

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(1)
        return inner(req)

    fetcher, clock = _fetcher(handler)
    await fetcher.fetch(URL)
    clock.now += 89
    await fetcher.fetch(URL)
    assert len(calls) == 1
    clock.now += 2  # signature expired -> refetch (the stale copy is still usable meanwhile)
    await fetcher.fetch(URL)
    assert len(calls) == 2


@pytest.mark.skipif(not HAS_CORE, reason="agentgw_core.sign_directory_response not built yet")
async def test_real_injected_key_is_dropped() -> None:
    """A key added by a cache/compromised host without the operator's private key is dropped."""
    privs, pubs, thumbs = _keys(1)
    _, injected, _ = _keys(1)
    now = int(T0)

    def handler(req: httpx.Request) -> httpx.Response:
        si, sig = agentgw_core.sign_directory_response(
            req.headers["host"], json.dumps({"keys": [json.loads(privs[0])]}), now, now + 3600
        )
        return _response(pubs + injected, si, sig)

    fetcher, _ = _fetcher(handler)
    doc = json.loads(await fetcher.fetch(URL))
    assert [agentgw_core.jwk_thumbprint(json.dumps(k)) for k in doc["keys"]] == thumbs
