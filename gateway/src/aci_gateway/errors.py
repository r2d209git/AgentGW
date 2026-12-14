"""ACI HTTP-level errors (contract error table) and their JSON rendering."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse

from aci_gateway.observability.hooks import observe_error

MAX_RETRY_AFTER_S = 3600.0


class AciError(Exception):
    """An error rendered as `{"error": code, "message": ..., **extra}` with an HTTP status."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        *,
        extra: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.status = status
        self.code = code
        self.message = message
        self.extra = dict(extra or {})
        self.headers = dict(headers or {})

    def to_response(self) -> JSONResponse:
        observe_error(self)  # phase 4: request code + denial metric/event (never raises)
        body = {"error": self.code, "message": self.message, **self.extra}
        return JSONResponse(body, status_code=self.status, headers=self.headers)


def signature_invalid(detail: str, message: str = "agent signature verification failed") -> AciError:
    return AciError(401, "aci_signature_invalid", message, extra={"detail": detail})


def signature_replay() -> AciError:
    return AciError(401, "aci_signature_replay", "signature nonce was already used")


def agent_not_allowed(message: str) -> AciError:
    return AciError(403, "aci_agent_not_allowed", message)


def token_invalid(message: str, resource_metadata: str) -> AciError:
    header = f'Bearer resource_metadata="{resource_metadata}"'
    return AciError(401, "aci_token_invalid", message, headers={"WWW-Authenticate": header})


def insufficient_scope(scope: str, resource_metadata: str) -> AciError:
    header = (
        f'Bearer error="insufficient_scope", scope="{scope}", '
        f'resource_metadata="{resource_metadata}"'
    )
    return AciError(
        403,
        "aci_insufficient_scope",
        f"token lacks required scope {scope}",
        extra={"required_scope": scope},
        headers={"WWW-Authenticate": header},
    )


def rate_limited(retry_after_s: float, subject: str) -> AciError:
    # The core returns inf when the request can never be satisfied (cost > capacity).
    bounded = min(retry_after_s, MAX_RETRY_AFTER_S) if retry_after_s == retry_after_s else 1.0
    retry = max(1, int(bounded + 0.999))
    return AciError(
        429,
        "aci_rate_limited",
        f"rate limit exceeded for {subject}",
        headers={"Retry-After": str(retry)},
    )


def version_unsupported(supported: tuple[str, ...]) -> AciError:
    return AciError(
        400,
        "aci_version_unsupported",
        "unsupported ACI-Version",
        extra={"supported": list(supported)},
    )


def bad_request(message: str, status: int = 400) -> AciError:
    return AciError(status, "aci_bad_request", message)


def upstream_error(message: str, status: int = 502) -> AciError:
    return AciError(status, "aci_upstream_error", message)


class UpstreamOutcomeUnknown(AciError):
    """P1: the request reached (or may have reached) the upstream but no definite answer came
    back (read timeout, dropped connection, 5xx, malformed/oversized response). The upstream may
    have committed: mutating flows must not release limits or allow re-execution."""

    def __init__(self, message: str, status: int = 502) -> None:
        super().__init__(status, "aci_upstream_error", message)

    def outcome_unknown_response(self) -> JSONResponse:
        observe_error(self, code="aci_upstream_outcome_unknown")
        body = {"error": "aci_upstream_outcome_unknown",
                "message": "the upstream outcome is unknown; do not assume it failed"}
        return JSONResponse(body, status_code=self.status)


def upstream_unknown(message: str, status: int = 502) -> UpstreamOutcomeUnknown:
    return UpstreamOutcomeUnknown(message, status)


def step_up_unavailable() -> AciError:
    """P10: fixed client message for CIBA / authorization-server failures (details are logged)."""
    return AciError(502, "aci_upstream_error", "step_up_unavailable")


DPOP_ALGS = "EdDSA ES256"


def dpop_invalid(message: str) -> AciError:
    header = f'DPoP error="invalid_dpop_proof", algs="{DPOP_ALGS}"'
    return AciError(401, "aci_token_invalid", message, headers={"WWW-Authenticate": header})


def idempotency_error(message: str, status: int = 400) -> AciError:
    return AciError(status, "aci_idempotency_error", message)


def limit_exceeded(
    message: str, remaining: Mapping[str, Any] | None = None, receipt: str | None = None
) -> AciError:
    extra: dict[str, Any] = {"remaining": dict(remaining) if remaining is not None else None}
    if receipt is not None:
        extra["receipt"] = receipt
    return AciError(403, "aci_limit_exceeded", message, extra=extra)


def step_up_denied(
    receipt: str | None = None, message: str = "the user denied the approval request"
) -> AciError:
    extra = {"receipt": receipt} if receipt is not None else {}
    return AciError(403, "aci_step_up_denied", message, extra=extra)


def step_up_required(message: str, resource_metadata: str) -> AciError:
    header = (
        f'Bearer error="insufficient_user_authentication", '
        f'error_description="{message}", resource_metadata="{resource_metadata}"'
    )
    return AciError(401, "aci_step_up_required", message, headers={"WWW-Authenticate": header})


def state_unavailable() -> AciError:
    return AciError(503, "aci_unavailable", "gateway state backend unavailable",
                    headers={"Retry-After": "1"})


async def aci_error_handler(_request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, AciError)
    return exc.to_response()
