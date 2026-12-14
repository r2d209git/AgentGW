"""Agent key directory fetching (Web Bot Auth) with SSRF guard and caching."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import socket
from collections.abc import Awaitable, Callable
from typing import Any, Protocol
from urllib.parse import urlsplit

import aci_core
import httpx

from aci_gateway.directory_cache import (
    DEFAULT_MAX_ENTRIES,
    NEGATIVE_TTL_S,
    CacheEntry,
    FetchLog,
    FetchThrottle,
    LruTtlCache,
)
from aci_gateway.directory_sig import DirectoryConfig, UnsignedDirectory, verify_signed_jwks
from aci_gateway.observability.hooks import observe_directory

FETCH_TIMEOUT_S = 3.0
MAX_DIRECTORY_BYTES = 64 * 1024
DEFAULT_TTL_S = 300
MAX_TTL_S = 3600
MIN_TTL_S = 60  # N4: max-age=0 would turn every request into a refresh
DIRECTORY_ACCEPT = "application/http-message-signatures-directory+json, application/json"

GENERIC_UNAVAILABLE = "directory_unavailable"  # the only text clients see (details are logged)
GENERIC_BLOCKED = "directory URL not allowed"
AUTHORITATIVE_GONE = frozenset({404, 410})
UNSIGNED_PREFIX = "unsigned_directory"
SNAPSHOT_LIMIT = 1_000

log = logging.getLogger("aci_gateway.directory")

Clock = Callable[[], float]
Resolver = Callable[[str, int], Awaitable[list[str]]]


class DirectoryBlocked(Exception):
    """Directory URL is not allowed (scheme / private address). Maps to 403."""


class DirectoryUnavailable(Exception):
    """Directory could not be fetched and no usable cached copy exists. Maps to 401 (fail-closed)."""


class _Throttled(DirectoryUnavailable):
    """Fetch refused by the local throttle: transient, never negative-cached (P6)."""


class _DirectoryGone(DirectoryUnavailable):
    """Directory answered 404/410: authoritative, the cached copy must be dropped."""


class KeyDirectoryFetcher(Protocol):
    async def fetch(self, url: str) -> str:
        """Return the directory JWKS as JSON text ({"keys": [...]})."""
        ...

    def mark_verified(self, url: str) -> None:
        """Called after a key from this directory verified a request signature (N4)."""
        ...


def _failure_outcome(exc: BaseException) -> str:
    if isinstance(exc, _Throttled):
        return "throttled"
    if str(exc).startswith(UNSIGNED_PREFIX):
        return "unsigned"
    return "failed"


def _thumbprints(jwks_json: str) -> list[str]:
    """RFC 7638 thumbprints of the cached (verified) keys; malformed keys are skipped."""
    try:
        keys = json.loads(jwks_json).get("keys", [])
    except (ValueError, AttributeError):
        return []
    out: list[str] = []
    for key in keys if isinstance(keys, list) else []:
        try:
            out.append(aci_core.jwk_thumbprint(json.dumps(key)))
        except (aci_core.AciCoreError, ValueError, TypeError):
            continue
    return out


def ip_is_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global  # e.g. 100.64.0.0/10 shared address space, documentation ranges
    )


async def resolve_host(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


def parse_max_age(cache_control: str | None) -> int:
    if not cache_control:
        return DEFAULT_TTL_S
    match = re.search(r"max-age=(\d+)", cache_control)
    if not match:
        return DEFAULT_TTL_S
    return max(min(int(match.group(1)), MAX_TTL_S), MIN_TTL_S)


def validate_jwks(text: str) -> str:
    """Ensure text is a JWKS document; returns it unchanged."""
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise DirectoryUnavailable("directory is not valid JSON") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
        raise DirectoryUnavailable("directory has no 'keys' array")
    return text


def pinned_request(
    url: str, pinned_ip: str | None
) -> tuple[httpx.URL, dict[str, str], dict[str, str]]:
    """(target URL, headers, request extensions) for a GET pinned to pinned_ip (None = no pin)."""
    original = httpx.URL(url)
    headers = {"Accept": DIRECTORY_ACCEPT}
    if pinned_ip is None:
        return original, headers, {}
    headers["Host"] = original.netloc.decode("ascii")
    headers["Connection"] = "close"
    extensions = {"sni_hostname": original.raw_host.decode("ascii")} if original.scheme == "https" else {}
    return original.copy_with(host=pinned_ip), headers, extensions


class HttpKeyDirectoryFetcher:
    """Fetches agent key directories over HTTP(S).

    Guards: https only (unless allow_insecure_http), every resolved IP must be public (unless
    allow_private_ips), no redirects, 3s timeout, 64 KiB cap.
    Cache (R5/R7): bounded LRU (default 10k). TTL = Cache-Control max-age capped at 3600s.
    On a failed refresh a stale copy is served for at most STALE_IF_ERROR_S past expiry, then
    fail closed; 404/410 evict the entry immediately. Failures are negative-cached briefly.
    Fetches of unseen URLs are limited globally and per origin (concurrency + rate), failing fast;
    refreshes of URLs whose keys verified a request signature (`mark_verified`) use a separate
    budget with per-origin bucket + concurrency 1 (P6/N4). Cache TTL is at least MIN_TTL_S.
    A throttle refusal is never negative-cached and falls back to a usable stale copy.
    Clients only ever see GENERIC_UNAVAILABLE / GENERIC_BLOCKED; details go to the log.

    DNS-rebinding defense: the host is resolved exactly once per fetch, ALL addresses are validated,
    and the connection goes to the first validated IP (the URL host is replaced by the IP literal)
    with the original Host header and TLS SNI = hostname (httpx `sni_hostname` extension), so the
    certificate is still verified for the hostname. Pinned requests send `Connection: close`, so a
    pooled IP-keyed connection opened for one hostname is never reused for another.
    Signed responses (Phase 3, `directory.require_signed_response`, default on): only keys whose
    directory-response signature verifies are kept, the TTL is capped at the earliest verified
    signature expiry, and a directory with no verified key is treated as unavailable.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        clock: Clock,
        allow_insecure_http: bool = False,
        allow_private_ips: bool = False,
        resolver: Resolver = resolve_host,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        directory: DirectoryConfig | None = None,
    ) -> None:
        self._sigcfg = directory or DirectoryConfig()
        self._warned_unsigned: set[str] = set()
        self._client = client
        self._clock = clock
        self._allow_http = allow_insecure_http
        self._allow_private = allow_private_ips
        self._resolver = resolver
        self._cache = LruTtlCache(max_entries)
        self._throttle = FetchThrottle(clock)
        self._fetch_log = FetchLog(max_entries)

    async def fetch(self, url: str) -> str:
        origin = self._check_scheme(url)
        now = self._clock()
        cached = self._cache.get(url)
        if cached is not None and cached.fresh(now):
            observe_directory("hit", url)
            return cached.jwks_json
        try:
            text, ttl = await self._refresh(url, origin, now)
        except DirectoryBlocked as exc:
            self._cache.forget(url)
            self._failed(url, "blocked", str(exc))
            raise
        except _DirectoryGone as exc:
            self._cache.forget(url)
            self._cache.mark_failed(url, now + NEGATIVE_TTL_S)
            log.warning("key directory gone url=%s: %s", url, exc)
            self._failed(url, "gone", str(exc))
            raise DirectoryUnavailable(GENERIC_UNAVAILABLE) from None
        except (httpx.HTTPError, DirectoryUnavailable, UnicodeDecodeError) as exc:
            log.warning("key directory fetch failed url=%s: %r", url, exc)
            outcome = _failure_outcome(exc)
            if cached is not None and cached.usable_stale(now):
                self._failed(url, "stale_served", f"{outcome}: {exc!r}")
                return cached.jwks_json
            self._failed(url, outcome, repr(exc))
            if not isinstance(exc, _Throttled):
                self._cache.evict(url)
            raise DirectoryUnavailable(GENERIC_UNAVAILABLE) from None
        self._cache.put(url, CacheEntry(text, now + ttl))
        self._fetch_log.ok(url, now)
        observe_directory("fetched", url)
        return text

    def _failed(self, url: str, outcome: str, detail: str) -> None:
        self._fetch_log.error(url, f"{outcome}: {detail}")
        observe_directory(outcome, url, detail)

    def reconfigure(self, directory: DirectoryConfig) -> None:
        """Hot reload (phase 4): swap the signature policy; on a change, cached directories are
        dropped so every key is re-fetched (and re-verified) under the new policy."""
        if directory == self._sigcfg:
            return
        self._sigcfg = directory
        self._cache.drop_positive()
        self._warned_unsigned.clear()

    def snapshot(self, limit: int = SNAPSHOT_LIMIT) -> list[dict[str, Any]]:
        """Admin view: one row per cached (or recently failed) directory URL."""
        now = self._clock()
        rows: list[dict[str, Any]] = []
        seen: set[str] = set()
        for url, entry in self._cache.entries():
            seen.add(url)
            rows.append(self._row(url, _thumbprints(entry.jwks_json), entry.expires_at,
                                  not entry.fresh(now)))
        for url in self._fetch_log.urls():
            if url not in seen:
                rows.append(self._row(url, [], None, None))
        return rows[:limit]

    def _row(self, url: str, keys: list[str], expires_at: float | None,
             stale: bool | None) -> dict[str, Any]:
        last_fetch, last_error = self._fetch_log.get(url)
        return {"url": url, "verified_keys": keys, "expires_at": expires_at, "stale": stale,
                "refresh_privileged": self._cache.is_known(url), "last_error": last_error,
                "last_fetch": last_fetch}

    def mark_verified(self, url: str) -> None:
        """Grant the refresh budget to a cached directory whose key verified a signature (N4)."""
        self._cache.mark_known(url)

    async def _refresh(self, url: str, origin: str, now: float) -> tuple[str, int]:
        if self._cache.recently_failed(url, now):
            raise DirectoryUnavailable("negative-cached after a recent failure")
        known = self._cache.is_known(url)
        if known:
            refused = self._throttle.try_acquire_refresh(url, origin)
        else:
            refused = self._throttle.try_acquire(origin)
        if refused is not None:
            raise _Throttled(refused)  # not negative-cached; caller may serve stale
        try:
            pinned_ip = await self._check_host(url)
            text, ttl, sig_headers = await self._download(url, pinned_ip)
            return self._apply_signature_policy(url, text, ttl, sig_headers, now)
        except (httpx.HTTPError, DirectoryUnavailable, UnicodeDecodeError):
            if not self._cache.recently_failed(url, now):
                self._cache.mark_failed(url, now + NEGATIVE_TTL_S)
            raise
        finally:
            if known:
                self._throttle.release_refresh(url, origin)
            else:
                self._throttle.release(origin)

    def _check_scheme(self, url: str) -> str:
        """Validate the scheme; returns the origin key used for throttling."""
        parts = urlsplit(url)
        allowed_schemes = ("https", "http") if self._allow_http else ("https",)
        if parts.scheme not in allowed_schemes or not parts.hostname:
            log.info("key directory blocked (scheme) url=%s", url)
            raise DirectoryBlocked(GENERIC_BLOCKED)
        return f"{parts.scheme}://{parts.hostname}:{parts.port or ''}"

    async def _check_host(self, url: str) -> str | None:
        """Resolve once + validate all addresses; returns the IP to pin (None in allow_private)."""
        if self._allow_private:
            return None
        parts = urlsplit(url)
        assert parts.hostname is not None  # checked by _check_scheme
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            ips = await self._resolver(parts.hostname, port)
        except OSError as exc:
            raise DirectoryUnavailable(f"cannot resolve {parts.hostname}") from exc
        if not ips or not all(ip_is_public(ip) for ip in ips):
            log.warning("key directory blocked (non-public address) url=%s ips=%s", url, ips)
            raise DirectoryBlocked(GENERIC_BLOCKED)
        return ips[0]

    def _apply_signature_policy(
        self, url: str, text: str, ttl: int, sig_headers: dict[str, str], now: float
    ) -> tuple[str, int]:
        """Phase 3: keep only keys with a valid directory signature; cap TTL at their expiry."""
        if not self._sigcfg.require_signed_response:
            if url not in self._warned_unsigned and len(self._warned_unsigned) < DEFAULT_MAX_ENTRIES:
                self._warned_unsigned.add(url)
                log.warning("directory signatures NOT required (require_signed_response=false) url=%s", url)
            return text, ttl
        try:
            verified, ttl_cap = verify_signed_jwks(url, text, sig_headers, int(now), self._sigcfg)
        except UnsignedDirectory as exc:
            raise DirectoryUnavailable(f"{UNSIGNED_PREFIX}: {exc}") from exc
        return verified, ttl if ttl_cap is None else min(ttl, ttl_cap)

    async def _download(self, url: str, pinned_ip: str | None) -> tuple[str, int, dict[str, str]]:
        target, headers, extensions = pinned_request(url, pinned_ip)
        async with self._client.stream(
            "GET", target, headers=headers, timeout=FETCH_TIMEOUT_S, follow_redirects=False,
            extensions=extensions,
        ) as resp:
            if resp.status_code in AUTHORITATIVE_GONE:
                raise _DirectoryGone(f"directory returned HTTP {resp.status_code}")
            if resp.status_code != 200:
                raise DirectoryUnavailable(f"directory returned HTTP {resp.status_code}")
            chunks: list[bytes] = []
            size = 0
            async for chunk in resp.aiter_bytes():
                size += len(chunk)
                if size > MAX_DIRECTORY_BYTES:
                    raise DirectoryUnavailable("directory exceeds 64 KiB")
                chunks.append(chunk)
            ttl = parse_max_age(resp.headers.get("cache-control"))
            sig_headers = {
                name: resp.headers[name]
                for name in ("signature-input", "signature")
                if name in resp.headers
            }
        return validate_jwks(b"".join(chunks).decode("utf-8")), ttl, sig_headers
