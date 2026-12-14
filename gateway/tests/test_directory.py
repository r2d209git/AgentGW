"""HttpKeyDirectoryFetcher: SSRF guard, size/time limits, caching, fail-closed."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest

from aci_gateway.directory import (
    DirectoryBlocked,
    DirectoryUnavailable,
    HttpKeyDirectoryFetcher,
    ip_is_public,
    parse_max_age,
    resolve_host,
    validate_jwks,
)
from aci_gateway.directory_cache import (
    MAX_INFLIGHT_PER_ORIGIN,
    NEGATIVE_TTL_S,
    FetchThrottle,
    LruTtlCache,
)
from aci_gateway.directory_sig import DirectoryConfig
from conftest import FakeClock

UNSIGNED = DirectoryConfig(require_signed_response=False)


def _legacy(*args: Any, **kw: Any) -> HttpKeyDirectoryFetcher:
    """Fetcher for the pre-Phase-3 tests (unsigned directories accepted, with a warning)."""
    kw.setdefault("directory", UNSIGNED)
    return HttpKeyDirectoryFetcher(*args, **kw)

URL = "https://agent.example/.well-known/http-message-signatures-directory"
JWKS = '{"keys":[]}'


def _resolver(ips: list[str]) -> Any:
    async def _resolve(_host: str, _port: int) -> list[str]:
        return ips
    return _resolve


def _fetcher(
    handler: Any, *, ips: list[str] | None = None, **kw: Any
) -> tuple[HttpKeyDirectoryFetcher, FakeClock]:
    clock = FakeClock()
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    resolver = _resolver(["93.184.216.34"] if ips is None else ips)
    return _legacy(client, clock=clock, resolver=resolver, **kw), clock


async def test_fetch_and_cache_with_max_age() -> None:
    calls: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        return httpx.Response(200, text=JWKS, headers={"cache-control": "max-age=10"})

    fetcher, clock = _fetcher(handler)
    assert await fetcher.fetch(URL) == JWKS
    assert await fetcher.fetch(URL) == JWKS
    assert len(calls) == 1
    assert "http-message-signatures-directory" in calls[0].headers["accept"]
    clock.now += 61
    await fetcher.fetch(URL)
    assert len(calls) == 2


async def test_stale_cache_used_on_failure_within_bound() -> None:
    """R5: stale-if-error only up to STALE_IF_ERROR_S past expiry, then fail closed."""
    state = {"ok": True}

    def handler(_req: httpx.Request) -> httpx.Response:
        if state["ok"]:
            return httpx.Response(200, text=JWKS, headers={"cache-control": "max-age=10"})
        raise httpx.ConnectError("down")

    fetcher, clock = _fetcher(handler)
    await fetcher.fetch(URL)
    state["ok"] = False
    clock.now += 10 + 3000
    assert await fetcher.fetch(URL) == JWKS  # stale, within the bound
    clock.now += NEGATIVE_TTL_S + 1
    assert await fetcher.fetch(URL) == JWKS
    clock.now += 3600  # now > expiry + 3600
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch(URL)
    state["ok"] = True  # dropped entry never comes back; a fresh fetch is needed
    clock.now += NEGATIVE_TTL_S + 1
    assert await fetcher.fetch(URL) == JWKS


@pytest.mark.parametrize("status", [404, 410])
async def test_gone_directory_evicts_cache(status: int) -> None:
    """R5: 404/410 is authoritative (key revocation): no stale fallback, entry evicted."""
    state = {"status": 200}

    def handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(state["status"], text=JWKS, headers={"cache-control": "max-age=10"})

    fetcher, clock = _fetcher(handler)
    await fetcher.fetch(URL)
    state["status"] = status
    clock.now += 61
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch(URL)
    state["status"] = 500  # later transient errors must not resurrect the revoked copy
    clock.now += NEGATIVE_TTL_S + 1
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch(URL)


async def test_changed_document_replaces_cache() -> None:
    docs = iter(['{"keys":[{"kid":"a"}]}', '{"keys":[{"kid":"b"}]}'])
    fetcher, clock = _fetcher(lambda _r: httpx.Response(200, text=next(docs)))
    assert "a" in await fetcher.fetch(URL)
    clock.now += 301
    assert '"b"' in await fetcher.fetch(URL)


@pytest.mark.parametrize(
    "response",
    [httpx.Response(404), httpx.Response(302, headers={"location": "https://x"}),
     httpx.Response(200, text="not json"), httpx.Response(200, text='{"nokeys":1}'),
     httpx.Response(200, content=b"\xff\xfe"),
     httpx.Response(200, content=b"x" * (64 * 1024 + 1))],
)
async def test_fail_closed_without_cache(response: httpx.Response) -> None:
    fetcher, _ = _fetcher(lambda _req: response)
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch(URL)


async def test_http_scheme_blocked_unless_dev_flag() -> None:
    fetcher, _ = _fetcher(lambda _req: httpx.Response(200, text=JWKS))
    with pytest.raises(DirectoryBlocked):
        await fetcher.fetch("http://agent.example/dir")
    with pytest.raises(DirectoryBlocked):
        await fetcher.fetch("file:///etc/passwd")
    dev, _ = _fetcher(lambda _req: httpx.Response(200, text=JWKS), allow_insecure_http=True)
    assert await dev.fetch("http://agent.example/dir") == JWKS


@pytest.mark.parametrize(
    "ips", [["127.0.0.1"], ["10.0.0.5"], ["169.254.169.254"], ["::1"], ["::ffff:192.168.1.1"],
            ["93.184.216.34", "192.168.0.1"], []],
)
async def test_private_addresses_blocked(ips: list[str]) -> None:
    fetcher, _ = _fetcher(lambda _req: httpx.Response(200, text=JWKS), ips=ips)
    with pytest.raises(DirectoryBlocked):
        await fetcher.fetch(URL)


async def test_private_allowed_with_dev_flag() -> None:
    fetcher, _ = _fetcher(
        lambda _req: httpx.Response(200, text=JWKS), ips=["127.0.0.1"], allow_private_ips=True
    )
    assert await fetcher.fetch(URL) == JWKS


async def test_resolution_failure() -> None:
    async def failing(_host: str, _port: int) -> list[str]:
        raise OSError("nxdomain")

    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    fetcher = _legacy(client, clock=FakeClock(), resolver=failing)
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch(URL)


async def test_resolve_host_localhost() -> None:
    assert await resolve_host("localhost", 80)


def test_helpers() -> None:
    assert ip_is_public("93.184.216.34")
    assert not ip_is_public("0.0.0.0")
    assert not ip_is_public("224.0.0.1")
    assert parse_max_age(None) == 300
    assert parse_max_age("no-cache") == 300
    assert parse_max_age("public, max-age=99999") == 3600
    assert validate_jwks(JWKS) == JWKS


async def test_connects_to_pinned_ip_with_host_and_sni() -> None:
    calls: list[httpx.Request] = []
    resolutions: list[str] = []

    async def resolve_once(host: str, _port: int) -> list[str]:
        resolutions.append(host)
        return ["93.184.216.34"]

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        return httpx.Response(200, text=JWKS)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    fetcher = _legacy(client, clock=FakeClock(), resolver=resolve_once)
    assert await fetcher.fetch("https://agent.example:8443/dir?x=1") == JWKS
    req = calls[0]
    assert resolutions == ["agent.example"]  # resolved exactly once
    assert req.url.host == "93.184.216.34" and req.url.port == 8443
    assert req.url.path == "/dir" and req.url.query == b"x=1"
    assert req.headers["host"] == "agent.example:8443"
    assert req.headers["connection"] == "close"
    assert req.extensions["sni_hostname"] == "agent.example"


async def test_pinned_ipv6_and_plain_http() -> None:
    calls: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        return httpx.Response(200, text=JWKS)

    fetcher, _ = _fetcher(handler, ips=["2606:2800:220:1:248:1893:25c8:1946"])
    await fetcher.fetch(URL)
    assert calls[0].url.host == "2606:2800:220:1:248:1893:25c8:1946"
    assert calls[0].headers["host"] == "agent.example"
    dev, _ = _fetcher(handler, allow_insecure_http=True)
    await dev.fetch("http://agent.example/dir")
    assert calls[1].url.host == "93.184.216.34"
    assert "sni_hostname" not in calls[1].extensions


async def test_rebinding_mixed_answer_never_connects() -> None:
    calls: list[httpx.Request] = []
    fetcher, _ = _fetcher(
        lambda r: calls.append(r) or httpx.Response(200, text=JWKS),
        ips=["93.184.216.34", "127.0.0.1"],
    )
    with pytest.raises(DirectoryBlocked):
        await fetcher.fetch(URL)
    assert calls == []


async def test_dev_private_mode_uses_hostname_unpinned() -> None:
    calls: list[httpx.Request] = []
    fetcher, _ = _fetcher(
        lambda r: calls.append(r) or httpx.Response(200, text=JWKS), allow_private_ips=True
    )
    await fetcher.fetch(URL)
    assert calls[0].url.host == "agent.example"
    assert "sni_hostname" not in calls[0].extensions


def test_shared_address_space_not_public() -> None:
    assert not ip_is_public("100.64.0.1")
    assert not ip_is_public("192.0.2.10")  # TEST-NET-1


# --- R7: bounded cache, throttling, negative cache, generic errors --------------------------------


async def test_cache_is_bounded_lru() -> None:
    calls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req.url.path)
        return httpx.Response(200, text=JWKS, headers={"cache-control": "max-age=3600"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    fetcher = _legacy(
        client, clock=FakeClock(), resolver=_resolver(["93.184.216.34"]), max_entries=2
    )
    for name in ("a", "b", "a", "c"):  # "b" is least recently used when "c" arrives
        await fetcher.fetch(f"https://h{name}.example/d")
    await fetcher.fetch("https://ha.example/d")
    await fetcher.fetch("https://hc.example/d")
    assert len(calls) == 3
    await fetcher.fetch("https://hb.example/d")
    assert len(calls) == 4
    with pytest.raises(ValueError):
        LruTtlCache(0)


async def test_negative_cache_suppresses_refetch() -> None:
    calls: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        return httpx.Response(500)

    fetcher, clock = _fetcher(handler)
    for _ in range(3):
        with pytest.raises(DirectoryUnavailable):
            await fetcher.fetch(URL)
    assert len(calls) == 1
    clock.now += NEGATIVE_TTL_S + 1
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch(URL)
    assert len(calls) == 2


async def test_per_origin_fetch_rate_limit() -> None:
    calls: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        return httpx.Response(200, text=JWKS)

    fetcher, _ = _fetcher(handler)
    for i in range(5):
        await fetcher.fetch(f"https://agent.example/d{i}")
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch("https://agent.example/d-burst")  # 6th distinct URL, same origin
    assert len(calls) == 5
    assert await fetcher.fetch("https://other.example/d") == JWKS  # other origins unaffected


async def test_per_origin_concurrency_limit() -> None:
    gate = asyncio.Event()
    started = 0

    async def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal started
        started += 1
        await gate.wait()
        return httpx.Response(200, text=JWKS)

    fetcher, _ = _fetcher(handler)
    tasks = [asyncio.create_task(fetcher.fetch(f"https://agent.example/c{i}")) for i in range(3)]
    await asyncio.sleep(0.01)
    gate.set()
    results = await asyncio.gather(*tasks, return_exceptions=True)
    assert started == MAX_INFLIGHT_PER_ORIGIN
    assert sum(isinstance(r, DirectoryUnavailable) for r in results) == 1


def test_throttle_global_limits() -> None:
    clock = FakeClock()
    throttle = FetchThrottle(clock)
    refused = [throttle.try_acquire(f"o{i}") for i in range(40)]
    assert refused.count(None) == 32 and refused[-1] == "global concurrency limit"
    for i in range(32):
        throttle.release(f"o{i}")
    throttle.release("never-acquired")  # tolerated
    results = [throttle.try_acquire(f"p{i}") or throttle.release(f"p{i}") for i in range(60)]
    assert results.count(None) == 60 - 32  # 32 burst tokens already used above
    assert throttle.try_acquire("q") == "global fetch rate limit"


async def test_errors_are_generic_for_clients(caplog: pytest.LogCaptureFixture) -> None:
    fetcher, _ = _fetcher(lambda _r: httpx.Response(502))
    with pytest.raises(DirectoryUnavailable) as unavailable:
        await fetcher.fetch(URL)
    assert str(unavailable.value) == "directory_unavailable"
    assert "502" in caplog.text  # detail only in the log
    blocked, _ = _fetcher(lambda _r: httpx.Response(200, text=JWKS), ips=["10.0.0.1"])
    with pytest.raises(DirectoryBlocked) as exc:
        await blocked.fetch(URL)
    assert "10.0.0.1" not in str(exc.value) and "10.0.0.1" in caplog.text


# --- phase-2 review P6: refresh budget split, throttle refusals not negative-cached ---------------


async def test_directory_global_starvation_fixed() -> None:
    """P6 (ported PoC): unseen attacker URLs drain the new-URL budget, legit refresh still works."""
    clock = FakeClock()

    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"keys": []}, headers={"cache-control": "max-age=300"})

    fetcher = _legacy(
        httpx.AsyncClient(transport=httpx.MockTransport(handler)), clock=clock,
        resolver=_resolver(["93.184.216.34"]),
    )
    legit = "https://legit.example/dir"
    await fetcher.fetch(legit)
    fetcher.mark_verified(legit)  # its key verified a request signature
    clock.now += 300 + 3600 + 1  # expired beyond stale-if-error
    refused = 0
    for i in range(80):
        try:
            await fetcher.fetch(f"https://a{i}.attacker.example/d")
        except DirectoryUnavailable:
            refused += 1
    assert refused > 0  # the unseen-URL budget is exhausted
    assert await fetcher.fetch(legit) == '{"keys":[]}'


async def test_throttle_refusal_serves_stale_and_is_not_negative_cached() -> None:
    calls: list[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(str(req.url))
        return httpx.Response(200, text=JWKS, headers={"cache-control": "max-age=10"})

    fetcher, clock = _fetcher(handler)
    await fetcher.fetch(URL)
    fetcher.mark_verified(URL)
    clock.now += 61
    fetcher._throttle._refreshing.add(URL)  # simulate a refresh already in flight
    assert await fetcher.fetch(URL) == JWKS  # refused -> usable stale copy
    fetcher._throttle._refreshing.discard(URL)
    assert await fetcher.fetch(URL) == JWKS  # no negative cache: refetched immediately
    assert len(calls) == 2


async def test_throttle_refusal_for_unseen_url_is_not_negative_cached() -> None:
    fetcher, _ = _fetcher(lambda _r: httpx.Response(200, text=JWKS))
    for i in range(5):
        await fetcher.fetch(f"https://agent.example/u{i}")
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch("https://agent.example/late")  # per-origin bucket empty
    assert not fetcher._cache.recently_failed("https://agent.example/late", fetcher._clock())


def test_refresh_budget_limits() -> None:
    """N4: one refresh per URL and per origin in flight, per-origin bucket, global caps."""
    clock = FakeClock()
    throttle = FetchThrottle(clock)
    assert throttle.try_acquire_refresh("u", "o") is None
    assert throttle.try_acquire_refresh("u", "o") == "refresh already in flight"
    assert throttle.try_acquire_refresh("u2", "o") == "per-origin refresh concurrency limit"
    throttle.release_refresh("u", "o")
    assert throttle.try_acquire_refresh("u", "o") is None  # 2nd token of the per-origin burst
    throttle.release_refresh("u", "o")
    assert throttle.try_acquire_refresh("u", "o") == "per-origin refresh rate limit"
    for i in range(15):
        assert throttle.try_acquire_refresh(f"v{i}", f"o{i}") is None
    assert throttle.try_acquire_refresh("w", "ow") is None  # 16th in flight
    assert throttle.try_acquire_refresh("w2", "ow2") == "refresh concurrency limit"
    for i in range(15):
        throttle.release_refresh(f"v{i}", f"o{i}")
    throttle.release_refresh("w", "ow")
    results = [
        throttle.try_acquire_refresh(f"x{i}", f"p{i}") or throttle.release_refresh(f"x{i}", f"p{i}")
        for i in range(120)
    ]
    assert results.count(None) == 120 - 18 and results[-1] == "refresh rate limit"
    clock.now += 60  # per-origin bucket refills
    assert throttle.try_acquire_refresh("u", "o") is None


async def test_gone_url_loses_refresh_privilege() -> None:
    state = {"status": 200}
    fetcher, clock = _fetcher(lambda _r: httpx.Response(state["status"], text=JWKS))
    await fetcher.fetch(URL)
    assert not fetcher._cache.is_known(URL)  # a valid JWKS alone is not enough (N4)
    fetcher.mark_verified(URL)
    assert fetcher._cache.is_known(URL)
    state["status"] = 410
    clock.now += 301
    with pytest.raises(DirectoryUnavailable):
        await fetcher.fetch(URL)
    assert not fetcher._cache.is_known(URL)


# --- recheck N4 ----------------------------------------------------------------------------------


def test_min_cache_ttl() -> None:
    assert parse_max_age("max-age=0") == 60
    assert parse_max_age("max-age=59") == 60
    assert parse_max_age("max-age=120") == 120


async def test_mark_verified_requires_cached_entry() -> None:
    fetcher, _ = _fetcher(lambda _r: httpx.Response(200, text=JWKS))
    fetcher.mark_verified(URL)  # never fetched: ignored
    assert not fetcher._cache.is_known(URL)


async def test_unverified_url_uses_new_url_budget() -> None:
    """N4: a URL whose JWKS was valid but never verified a signature gets no refresh privilege."""
    fetcher, clock = _fetcher(lambda _r: httpx.Response(200, text=JWKS))
    used: list[str] = []
    real_new, real_refresh = fetcher._throttle.try_acquire, fetcher._throttle.try_acquire_refresh
    fetcher._throttle.try_acquire = lambda o: used.append("new") or real_new(o)  # type: ignore[method-assign]
    fetcher._throttle.try_acquire_refresh = (  # type: ignore[method-assign]
        lambda u, o: used.append("refresh") or real_refresh(u, o)
    )
    await fetcher.fetch(URL)
    clock.now += 301
    await fetcher.fetch(URL)
    fetcher.mark_verified(URL)
    clock.now += 301
    await fetcher.fetch(URL)
    assert used == ["new", "new", "refresh"]


async def test_p6_known_attacker_url_cannot_starve_refresh() -> None:
    """N4 (ported PoC test_p6_known_attacker_url_starves_refresh): a verified attacker directory
    with max-age=0 hammered at 1 req/s never stops the legit directory from refreshing."""
    clock = FakeClock()
    hits = {"good": 0, "evil": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.headers["host"] == "evil.example":
            hits["evil"] += 1
            return httpx.Response(200, text=JWKS, headers={"cache-control": "max-age=0"})
        hits["good"] += 1
        return httpx.Response(200, text=JWKS, headers={"cache-control": "max-age=300"})

    fetcher = _legacy(
        httpx.AsyncClient(transport=httpx.MockTransport(handler)), clock=clock,
        allow_private_ips=True,
    )
    good, evil = "https://good.example/d", "https://evil.example/d"
    for url in (good, evil):
        await fetcher.fetch(url)
        fetcher.mark_verified(url)
    for _ in range(3 * 3600):  # three hours of sustained attacker traffic
        clock.now += 1
        await fetcher.fetch(evil)
        assert await fetcher.fetch(good) == JWKS  # never fail-closed
    assert hits["evil"] <= 3 * 60 + 3  # min TTL 60s + per-origin refresh bucket
    assert hits["good"] >= 3 * 3600 // 300 - 1  # legit refreshed on schedule
