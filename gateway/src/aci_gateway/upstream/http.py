"""R11: bounded upstream HTTP — byte cap, total deadline, early stop on the matching SSE response."""

from __future__ import annotations

import asyncio
import codecs
from dataclasses import dataclass
from typing import Any

import httpx

from aci_gateway import errors

# Raised before any request byte was written: the upstream cannot have executed anything (P1).
NOT_SENT_ERRORS = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout,
                   httpx.UnsupportedProtocol)
MAX_CONNECT_TIMEOUT_S = 5.0


def request_timeout(deadline_s: float) -> httpx.Timeout:
    """N2: connect/pool waits end strictly before the total deadline, so a black-holed SYN or an
    exhausted pool surfaces as ConnectTimeout/PoolTimeout (not sent) instead of the outer
    deadline (outcome unknown)."""
    before_send = min(MAX_CONNECT_TIMEOUT_S, deadline_s / 2)
    return httpx.Timeout(deadline_s, connect=before_send, pool=before_send)

def _event_messages(event: str) -> list[dict[str, Any]]:
    from aci_gateway.upstream.mcp import parse_sse_messages  # local: avoid an import cycle

    return parse_sse_messages(event)


class SseScanner:
    """Incrementally parses an SSE stream and remembers the JSON-RPC response for `msg_id`."""

    def __init__(self, msg_id: Any) -> None:
        self._id = msg_id
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._buf = ""
        self.found: dict[str, Any] | None = None

    def feed(self, chunk: bytes) -> bool:
        self._buf += self._decoder.decode(chunk).replace("\r\n", "\n")
        while "\n\n" in self._buf:
            event, self._buf = self._buf.split("\n\n", 1)
            for msg in _event_messages(event):
                if msg.get("id") == self._id and ("result" in msg or "error" in msg):
                    self.found = msg
                    return True
        return False


@dataclass(frozen=True)
class BoundedResponse:
    status_code: int
    headers: httpx.Headers
    body: bytes
    sse_message: dict[str, Any] | None = None  # set when an SseScanner found the response

    @property
    def is_sse(self) -> bool:
        return self.headers.get("content-type", "").startswith("text/event-stream")


async def _read(
    resp: httpx.Response, max_bytes: int, scanner: SseScanner | None
) -> BoundedResponse:
    chunks: list[bytes] = []
    size = 0
    sse = resp.headers.get("content-type", "").startswith("text/event-stream")
    async for chunk in resp.aiter_bytes():
        size += len(chunk)
        if size > max_bytes:
            raise errors.upstream_unknown("upstream response too large")
        chunks.append(chunk)
        if sse and scanner is not None and scanner.feed(chunk):
            break  # matching response arrived: stop reading the stream
    found = scanner.found if scanner is not None else None
    return BoundedResponse(resp.status_code, resp.headers, b"".join(chunks), found)


async def bounded_request(
    client: httpx.AsyncClient, method: str, url: str | httpx.URL, *, max_bytes: int,
    deadline_s: float,
    scanner: SseScanner | None = None, **kwargs: Any,
) -> BoundedResponse:
    """Send a request; the whole exchange (connect + body) must finish within deadline_s.

    P1 classification: failures before the request left (connect/pool errors) raise a plain
    upstream_error (nothing executed); anything after that raises UpstreamOutcomeUnknown."""
    try:
        async with asyncio.timeout(deadline_s):
            async with client.stream(method, url, timeout=request_timeout(deadline_s),
                                     **kwargs) as resp:
                return await _read(resp, max_bytes, scanner)
    except NOT_SENT_ERRORS as exc:
        raise errors.upstream_error(f"upstream unreachable: {type(exc).__name__}") from exc
    except (TimeoutError, httpx.TimeoutException) as exc:
        raise errors.upstream_unknown("upstream timed out", 504) from exc
    except httpx.HTTPError as exc:
        raise errors.upstream_unknown(f"upstream failed: {type(exc).__name__}") from exc
