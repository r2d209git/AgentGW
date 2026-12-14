"""RFC 9449 DPoP: proof-of-possession for sender-constrained access tokens."""

from __future__ import annotations

from collections.abc import Callable

import aci_core

from aci_gateway import errors
from aci_gateway.config import GatewayConfig
from aci_gateway.state import StateStore
from aci_gateway.tokens import UserContext

DPOP_ALGS = ["EdDSA", "ES256"]


class DpopVerifier:
    def __init__(self, cfg: GatewayConfig, store: StateStore, clock: Callable[[], float]) -> None:
        self._htu = cfg.resource
        self._max_age = cfg.authorization.dpop_max_age_s
        self._store = store
        self._clock = clock

    async def check(self, user: UserContext, proof: str | None, method: str) -> str | None:
        """Verify the DPoP proof for a bound token; returns the proven key thumbprint (jkt).

        Unbound tokens must use the Bearer scheme (returns None); bound tokens (cnf.jkt) must use
        the DPoP scheme with a valid, fresh, non-replayed proof for this request.
        """
        if user.cnf_jkt is None:
            if user.scheme == "dpop":
                raise errors.dpop_invalid("DPoP scheme used with a token that is not DPoP-bound")
            return None
        if user.scheme != "dpop":
            raise errors.dpop_invalid("DPoP-bound token must be sent with the DPoP scheme")
        if not proof or "," in proof:
            raise errors.dpop_invalid("exactly one DPoP proof header is required")
        try:
            info = aci_core.verify_dpop_proof(
                proof, method, self._htu, int(self._clock()), self._max_age,
                user.token, user.cnf_jkt, DPOP_ALGS,
            )
        except aci_core.AciCoreError as exc:
            raise errors.dpop_invalid(f"invalid DPoP proof ({exc.code})") from exc
        jkt = str(info["jkt"])
        replay_key = f"dpop:{jkt}:{info['jti']}"
        if not await self._store.check_and_insert_nonce(replay_key, 2 * self._max_age):
            raise errors.dpop_invalid("DPoP proof was already used")
        return jkt
