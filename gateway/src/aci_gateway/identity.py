"""L1 agent identity: RFC 9421 HTTP Message Signatures (Web Bot Auth profile)."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

import aci_core

from aci_gateway import errors
from aci_gateway.config import AgentsConfig, SignatureConfig
from aci_gateway.directory import DirectoryBlocked, DirectoryUnavailable, KeyDirectoryFetcher
from aci_gateway.state import StateStore

BASE_COMPONENTS = ("@method", "@authority", "@path", "signature-agent")
# R2: when present these headers must be covered, binding the agent signature to the user token.
BOUND_HEADERS = ("authorization", "dpop")
log = logging.getLogger("aci_gateway.identity")
WEB_BOT_AUTH_TAG = "web-bot-auth"

_SF_STRING = re.compile(r'^\s*"([^"\\]*)"\s*$')
_SF_DICT_MEMBER = re.compile(r'([a-z*][a-z0-9_\-.*]*)\s*=\s*"([^"\\]*)"')
_SIG_INPUT_MEMBER = re.compile(r'([a-z*][a-z0-9_\-.*]*)\s*=\s*\([^)]*\)((?:\s*;[^,]*)*)')
_TAG_PARAM = re.compile(r';\s*tag\s*=\s*"([^"]*)"')


@dataclass(frozen=True)
class SignedRequest:
    """Transport-neutral view of the incoming request needed for verification."""

    method: str
    authority: str
    path: str
    query: str | None
    headers: Mapping[str, str]  # lowercase names, combined values
    body: bytes


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str  # directory origin, e.g. "https://agent.example"
    directory_url: str
    keyid: str
    label: str
    nonce: str | None


def select_label(signature_input: str) -> str:
    """First label tagged web-bot-auth, else the first label."""
    members = _SIG_INPUT_MEMBER.findall(signature_input)
    if not members:
        raise errors.signature_invalid("signature_malformed", "cannot parse Signature-Input")
    for label, params in members:
        tag = _TAG_PARAM.search(params)
        if tag and tag.group(1) == WEB_BOT_AUTH_TAG:
            return label
    return members[0][0]


def parse_signature_agent(value: str, label: str) -> str:
    """Signature-Agent as SF string, or SF dictionary member keyed by the signature label."""
    single = _SF_STRING.match(value)
    if single:
        return single.group(1)
    members = dict(_SF_DICT_MEMBER.findall(value))
    if label in members:
        return members[label]
    raise errors.signature_invalid("signature_malformed", "cannot parse Signature-Agent")


def directory_origin(url: str) -> str:
    parts = urlsplit(url)
    if not parts.scheme or not parts.netloc:
        raise errors.signature_invalid("signature_malformed", "Signature-Agent is not an absolute URL")
    return f"{parts.scheme}://{parts.netloc}".lower()


class AgentVerifier:
    def __init__(
        self,
        agents: AgentsConfig,
        signature: SignatureConfig,
        fetcher: KeyDirectoryFetcher,
        clock: Callable[[], float],
        store: StateStore,
    ) -> None:
        self._agents = agents
        self._sig = signature
        self._fetcher = fetcher
        self._clock = clock
        self._store = store
        # `created` may be up to max_age in the future, so nonces must outlive 2 * max_age.
        self._nonce_ttl = max(2 * signature.max_age_s, 60)

    async def verify(self, req: SignedRequest) -> AgentIdentity:
        sig_input, sig, agent_hdr = self._require_headers(req.headers)
        label = select_label(sig_input)
        directory_url = parse_signature_agent(agent_hdr, label)
        agent_id = directory_origin(directory_url)
        self._check_registered(directory_url)
        jwks_json = await self._fetch_keys(directory_url)
        now = int(self._clock())
        components = list(BASE_COMPONENTS)
        components += [h for h in BOUND_HEADERS if h in req.headers]
        if req.body:
            components.append("content-digest")
        try:
            info = aci_core.verify_http_signature(
                req.method, req.authority, req.path, req.query, dict(req.headers),
                sig_input, sig, jwks_json, now, self._sig.max_age_s, components, label,
            )
        except aci_core.AciCoreError as exc:
            raise errors.signature_invalid(exc.code) from exc
        if info.get("tag") != WEB_BOT_AUTH_TAG:  # the core does not enforce the tag
            raise errors.signature_invalid("signature_tag_invalid", 'tag must be "web-bot-auth"')
        if req.body:
            self._check_digest(req.headers, req.body)
        nonce = info.get("nonce")
        if nonce is None and self._sig.require_nonce:
            raise errors.signature_invalid("nonce_missing", "signature nonce is required")
        self._fetcher.mark_verified(directory_url)  # N4: only now does it earn refresh budget
        return AgentIdentity(agent_id, directory_url, info["keyid"], info["label"], nonce)

    @staticmethod
    def _require_headers(headers: Mapping[str, str]) -> tuple[str, str, str]:
        names = ("signature-input", "signature", "signature-agent")
        values = [headers.get(n) for n in names]
        if not all(values):
            missing = [n for n, v in zip(names, values, strict=True) if not v]
            raise errors.signature_invalid(
                "signature_missing", f"missing header(s): {', '.join(missing)}"
            )
        return values[0], values[1], values[2]  # type: ignore[return-value]

    def _check_registered(self, directory_url: str) -> None:
        if self._agents.registered_only and directory_url not in self._agents.allowed_directories:
            raise errors.agent_not_allowed("agent key directory is not registered")

    async def _fetch_keys(self, directory_url: str) -> str:
        try:
            return await self._fetcher.fetch(directory_url)
        except DirectoryBlocked as exc:
            log.warning("agent directory blocked: %s (%s)", directory_url, exc)
            raise errors.agent_not_allowed("agent key directory is not allowed") from exc
        except DirectoryUnavailable as exc:
            log.warning("agent directory unavailable: %s (%s)", directory_url, exc)
            raise errors.signature_invalid(
                "directory_unavailable", "agent key directory unavailable") from exc

    @staticmethod
    def _check_digest(headers: Mapping[str, str], body: bytes) -> None:
        header = headers.get("content-digest")
        if not header:
            raise errors.signature_invalid("digest_missing", "Content-Digest header required")
        try:
            ok = aci_core.verify_content_digest(header, body)
        except aci_core.AciCoreError as exc:
            raise errors.signature_invalid(exc.code) from exc
        if not ok:
            raise errors.signature_invalid("digest_mismatch", "Content-Digest does not match body")

    async def check_replay(self, agent: AgentIdentity) -> None:
        """Record the signature nonce (R8: call AFTER the per-agent rate limit)."""
        if agent.nonce is None:
            return
        key = f"sig:{agent.keyid}:{agent.nonce}"
        if not await self._store.check_and_insert_nonce(key, self._nonce_ttl):
            raise errors.signature_replay()
