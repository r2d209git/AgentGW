"""Config status / change endpoints. All rules are enforced by core's ConfigManager."""

from __future__ import annotations

from typing import Annotated, Any

from agentgw.config_manager import (
    ConfigError,
    ConfigManager,
    ConfirmRequired,
    InvalidConfig,
    StaleConfig,
)
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from agentgw_admin.auth import Principal
from agentgw_admin.deps import (
    admin_state,
    bad_request,
    read_json,
    require_editor,
    require_viewer,
)

router = APIRouter(prefix="/admin/api")
Viewer = Annotated[Principal, Depends(require_viewer)]
Editor = Annotated[Principal, Depends(require_editor)]
MAX_COMMENT = 500
RESTART_ONLY = ("public_base_url", "mcp_path", "upstream", "state", "receipts",
                "authorization (issuer, keys, CIBA endpoints, client auth)", "signature",
                "metering.db_path", "plugins", "observability", "config_history", "dev")


def _manager(request: Request) -> ConfigManager:
    return admin_state(request).ctx.config_manager


def _etag(sha: str) -> dict[str, str]:
    return {"ETag": f'"{sha}"'}


def config_error_response(exc: ConfigError, manager: ConfigManager) -> JSONResponse:
    body: dict[str, Any] = {"error": exc.code, "message": str(exc)}
    if isinstance(exc, InvalidConfig):
        body |= exc.result.to_json()
    if isinstance(exc, StaleConfig):
        body["version_sha"] = manager.current().version_sha
    if isinstance(exc, ConfirmRequired):  # A4: 409 agentgw_config_confirm_required
        body["security_warnings"] = exc.security_warnings
    return JSONResponse(body, status_code=exc.status)


@router.get("/config")
async def get_config(request: Request, _p: Viewer) -> JSONResponse:
    manager = _manager(request)
    snap = manager.current()
    body = {
        "version_sha": snap.version_sha,
        "loaded_at": snap.loaded_at,
        "source_path": snap.source_path,
        "writable": manager.writable,
        "editable_sections": list(manager.editable_sections),
        "restart_only": list(RESTART_ONLY),
        "editable": manager.editable(),
        "config": manager.redacted_config(),
    }
    return JSONResponse(body, headers=_etag(snap.version_sha))


@router.get("/config/schema")
async def config_schema(request: Request, _p: Viewer) -> dict[str, Any]:
    return _manager(request).schema()


async def _edit_body(request: Request, *, need_comment: bool) -> dict[str, Any]:
    body = await read_json(request)
    if not isinstance(body, dict) or not isinstance(body.get("config", {}), dict):
        raise bad_request("body must be an object with a 'config' object")
    confirm = body.get("confirm_security_downgrade", False)
    if not isinstance(confirm, bool):
        raise bad_request("'confirm_security_downgrade' must be a boolean")
    if need_comment:
        comment = body.get("comment")
        if not isinstance(comment, str) or not comment.strip() or len(comment) > MAX_COMMENT:
            raise bad_request(f"'comment' is required (1-{MAX_COMMENT} characters)")
    return body


@router.post("/config/validate")
async def validate_config(request: Request, _p: Editor) -> dict[str, Any]:
    body = await _edit_body(request, need_comment=False)
    if "config" not in body:
        raise bad_request("'config' is required")
    return _manager(request).validate(body["config"]).to_json()


@router.put("/config")
async def put_config(request: Request, principal: Editor) -> JSONResponse:
    body = await _edit_body(request, need_comment=True)
    if "config" not in body:
        raise bad_request("'config' is required")
    manager = _manager(request)
    try:
        snap = await manager.apply(body["config"], author=principal.name,
                                   comment=body["comment"].strip(),
                                   if_match=request.headers.get("if-match"),
                                   confirm_security_downgrade=body.get(
                                       "confirm_security_downgrade", False))
    except ConfigError as exc:
        return config_error_response(exc, manager)
    return JSONResponse({"version_sha": snap.version_sha}, headers=_etag(snap.version_sha))


@router.post("/config/rollback")
async def rollback_config(request: Request, principal: Editor) -> JSONResponse:
    body = await _edit_body(request, need_comment=True)
    sha = body.get("sha")
    if not isinstance(sha, str):
        raise bad_request("'sha' is required")
    manager = _manager(request)
    try:
        snap = await manager.rollback(sha, author=principal.name,
                                      comment=body["comment"].strip(),
                                      if_match=request.headers.get("if-match"),
                                      confirm_security_downgrade=body.get(
                                          "confirm_security_downgrade", False))
    except ConfigError as exc:
        return config_error_response(exc, manager)
    return JSONResponse({"version_sha": snap.version_sha}, headers=_etag(snap.version_sha))


@router.get("/config/history")
async def history(request: Request, _p: Viewer) -> list[dict[str, Any]]:
    return _manager(request).history()


@router.get("/config/history/{sha}")
async def history_version(request: Request, _p: Viewer, sha: str) -> JSONResponse:
    manager = _manager(request)
    try:
        return JSONResponse({"sha": sha, "config": manager.history_version(sha)})
    except ConfigError as exc:
        return config_error_response(exc, manager)


@router.get("/audit")
async def audit(request: Request, _p: Viewer, cursor: int | None = None,
                limit: int = 50) -> dict[str, Any]:
    return _manager(request).audit(cursor, limit)


@router.get("/audit/verify")
async def audit_verify(request: Request, _p: Viewer) -> dict[str, Any]:
    return _manager(request).verify_audit()
