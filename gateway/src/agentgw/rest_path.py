"""A1: REST binding paths can never change the upstream origin.

Config time: `check_rest_path` rejects anything but a plain absolute path made of literal
segments and whole-segment `{param}` placeholders. Request time: `join_upstream_url` replaces only
the path of the parsed base URL and re-checks scheme/host/port against it.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

import httpx

_PLACEHOLDER = re.compile(r"^\{[A-Za-z_][A-Za-z0-9_]*\}$")
_SEGMENT_CHARS = re.compile(r"^[A-Za-z0-9\-._~!$&'()*+,;=:%]*$")  # RFC 3986 pchar minus '@'
_ENCODED_SEPARATORS = ("%2f", "%5c", "%00", "%40", "%23", "%3f")


class UnsafeUpstreamUrl(ValueError):
    """The joined URL does not stay on the configured upstream origin."""


def check_rest_path(path: str) -> None:
    if not path.startswith("/"):
        raise ValueError("rest.path must start with '/'")
    if "//" in path:
        raise ValueError("rest.path must not contain '//'")
    if any(c in path for c in "@\\#?") or any(ord(c) < 0x21 or ord(c) == 0x7F for c in path):
        raise ValueError("rest.path must not contain '@', '\\', '#', '?', spaces or control "
                         "characters")
    for segment in path[1:].split("/"):
        _check_segment(segment)


def _check_segment(segment: str) -> None:
    if "{" in segment or "}" in segment:
        if not _PLACEHOLDER.match(segment):
            raise ValueError("rest.path {param} placeholders must be whole path segments")
        return
    if not _SEGMENT_CHARS.match(segment):
        raise ValueError(f"rest.path segment {segment!r} has characters outside RFC 3986")
    lowered = segment.lower()
    if any(enc in lowered for enc in _ENCODED_SEPARATORS):
        raise ValueError("rest.path must not contain encoded separators")
    if unquote(segment) in (".", ".."):
        raise ValueError("rest.path must not contain '.' or '..' segments")


def _origin(url: httpx.URL) -> tuple[str, str, int | None]:
    return url.scheme, url.host, url.port


def join_upstream_url(base: httpx.URL, filled_path: str) -> httpx.URL:
    """base_url + filled path (already percent-encoded), with the origin re-checked."""
    if not filled_path.startswith("/") or "//" in filled_path or "@" in filled_path:
        raise UnsafeUpstreamUrl("upstream path is not a plain absolute path")
    raw = base.raw_path.split(b"?", 1)[0].rstrip(b"/") + filled_path.encode("ascii")
    url = base.copy_with(raw_path=raw)
    if _origin(url) != _origin(base) or url.userinfo != base.userinfo:
        raise UnsafeUpstreamUrl("upstream URL left the configured origin")
    return url
