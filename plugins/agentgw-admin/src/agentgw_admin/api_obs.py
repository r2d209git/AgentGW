"""Read-only observability endpoints (viewer role). They only call the plugin API."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Request

from agentgw_admin.auth import Principal
from agentgw_admin.deps import (
    bad_request,
    not_found,
    queries,
    read_json,
    require_viewer,
    resolve,
)

router = APIRouter(prefix="/admin/api")
Viewer = Annotated[Principal, Depends(require_viewer)]
MAX_LIMIT = 500
_ID_MAX = 128


def _limit(value: int) -> int:
    return max(1, min(value, MAX_LIMIT))


@router.get("/session")
async def session(principal: Viewer) -> dict[str, str]:
    return {"name": principal.name, "role": principal.role}


@router.get("/overview")
async def overview(request: Request, _p: Viewer) -> Any:
    return await resolve(queries(request).overview())


@router.get("/timeseries")
async def timeseries(request: Request, _p: Viewer, metric: str = "requests",
                     window: Literal["1h", "24h", "7d"] = "1h",
                     step: Annotated[int | None, Query(gt=0, le=86400)] = None) -> Any:
    try:
        return await resolve(queries(request).timeseries(metric, window=window, step_s=step))
    except ValueError as exc:
        raise bad_request(str(exc)) from None


@router.get("/usage")
async def usage(request: Request, _p: Viewer,
                from_: Annotated[float | None, Query(alias="from")] = None,
                to: float | None = None,
                group_by: Literal["tool", "agent", "result", "day"] = "tool",
                limit: int = 100) -> Any:
    try:
        return await resolve(queries(request).usage(
            from_ts=from_, to_ts=to, group_by=group_by, limit=_limit(limit)))
    except ValueError as exc:
        raise bad_request(str(exc)) from None


@router.get("/receipts")
async def receipts(request: Request, _p: Viewer, cursor: str | None = None, limit: int = 50,
                   tool: str | None = None, result: str | None = None) -> Any:
    try:
        return await resolve(queries(request).receipts(
            cursor=cursor, limit=_limit(limit), tool=tool, result=result))
    except ValueError as exc:
        raise bad_request(str(exc)) from None


@router.get("/receipts/{receipt_id}")
async def receipt(request: Request, principal: Viewer, receipt_id: str) -> Any:
    if len(receipt_id) > _ID_MAX:
        raise not_found("unknown receipt")
    # A8: the raw JWS carries the raw user subject -> editors only; viewers get jws: null
    found = await resolve(queries(request).receipt(
        receipt_id, include_jws=principal.allows("editor")))
    if found is None:
        raise not_found("unknown receipt")
    return found


@router.post("/receipts/verify")
async def verify_receipts(request: Request, _p: Viewer) -> Any:
    body = await read_json(request)
    if not isinstance(body, dict):
        raise bad_request("body must be an object")
    from_id, to_id = body.get("from_id"), body.get("to_id")
    for value in (from_id, to_id):
        if value is not None and (not isinstance(value, str) or len(value) > _ID_MAX):
            raise bad_request("from_id / to_id must be receipt ids")
    try:
        return await resolve(queries(request).verify_receipts(from_id=from_id, to_id=to_id))
    except ValueError as exc:
        raise bad_request(str(exc)) from None


@router.get("/events")
async def events(request: Request, _p: Viewer, since_id: int | None = None,
                 kind: str | None = None, severity: str | None = None,
                 limit: int = 100) -> Any:
    return await resolve(queries(request).events(
        since_id=since_id, kind=kind, severity=severity, limit=_limit(limit)))


@router.get("/agents")
async def agents(request: Request, _p: Viewer) -> Any:
    return await resolve(queries(request).agents())


@router.get("/directories")
async def directories(request: Request, _p: Viewer) -> Any:
    return await resolve(queries(request).directories())
