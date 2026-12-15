"""Admin listener ASGI app: /admin/ SPA, /admin/api JSON API, /metrics."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Annotated

from agentgw.plugin import PluginContext
from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from agentgw_admin import api_config, api_obs
from agentgw_admin.auth import FailureLimiter, Principal, TokenAuth
from agentgw_admin.config import AdminConfig
from agentgw_admin.deps import AdminError, AdminState, require_viewer
from agentgw_admin.security import SecurityHeaders

STATIC_DIR = Path(__file__).parent / "static"
PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
IMMUTABLE = "public, max-age=31536000, immutable"
PLACEHOLDER = """<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><title>AgentGW 관리 콘솔</title></head>
<body><main><h1>AgentGW 관리 콘솔</h1>
<p>콘솔 화면이 빌드되지 않았습니다. <code>plugins/agentgw-admin/web</code>에서
<code>pnpm build</code>를 실행하세요. 관리 API는 <code>/admin/api</code>에서 동작합니다.</p>
</main></body></html>"""
log = logging.getLogger("agentgw_admin")


def build_admin_app(ctx: PluginContext, cfg: AdminConfig,
                    static_dir: Path = STATIC_DIR) -> SecurityHeaders:
    app = FastAPI(title="AgentGW admin", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.admin = AdminState(ctx, cfg, TokenAuth(cfg.tokens),
                                 FailureLimiter(cfg.failures_per_minute))
    _install_error_handlers(app)
    app.include_router(api_obs.router)
    app.include_router(api_config.router)
    _install_metrics(app)
    _install_static(app, static_dir)
    return SecurityHeaders(app)


def _install_error_handlers(app: FastAPI) -> None:
    async def admin_error(_r: Request, exc: Exception) -> Response:
        assert isinstance(exc, AdminError)
        return exc.to_response()

    async def invalid_request(_r: Request, exc: Exception) -> Response:
        assert isinstance(exc, RequestValidationError)
        first = exc.errors()[0] if exc.errors() else {}
        where = ".".join(str(p) for p in first.get("loc", ()))
        return JSONResponse({"error": "agentgw_admin_bad_request",
                             "message": f"{where}: {first.get('msg', 'invalid request')}"},
                            status_code=400)

    async def http_error(_r: Request, exc: Exception) -> Response:
        assert isinstance(exc, StarletteHTTPException)
        code = "agentgw_admin_not_found" if exc.status_code == 404 else "agentgw_admin_http_error"
        return JSONResponse({"error": code, "message": str(exc.detail)},
                            status_code=exc.status_code)

    async def internal(_r: Request, exc: Exception) -> Response:
        log.error("admin request failed", exc_info=exc)
        return JSONResponse({"error": "agentgw_admin_internal", "message": "internal error"},
                            status_code=500)

    app.add_exception_handler(AdminError, admin_error)
    app.add_exception_handler(RequestValidationError, invalid_request)
    app.add_exception_handler(StarletteHTTPException, http_error)
    app.add_exception_handler(Exception, internal)


def _metrics_content_type() -> str:
    try:
        from agentgw.observability import CONTENT_TYPE  # type: ignore[attr-defined]
    except ImportError:
        return PROMETHEUS_CONTENT_TYPE
    return str(CONTENT_TYPE)


def _install_metrics(app: FastAPI) -> None:
    @app.get("/metrics")
    async def metrics(request: Request,
                      _p: Annotated[Principal, Depends(require_viewer)]) -> Response:
        registry = request.app.state.admin.ctx.metrics
        if registry is None:
            raise AdminError(503, "agentgw_admin_unavailable", "metrics are not available")
        return Response(registry.render(), media_type=_metrics_content_type())


def _static_file(static_dir: Path, path: str) -> Path | None:
    root = static_dir.resolve()
    candidate = (root / path).resolve()
    if candidate != root and root in candidate.parents and candidate.is_file():
        return candidate
    return None


def _install_static(app: FastAPI, static_dir: Path) -> None:
    @app.get("/", include_in_schema=False)
    @app.get("/admin", include_in_schema=False)
    async def to_console() -> Response:
        return RedirectResponse("/admin/", status_code=308)

    @app.api_route("/admin/api/{rest:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"],
                   include_in_schema=False)
    async def unknown_api(rest: str) -> Response:
        raise AdminError(404, "agentgw_admin_not_found", "unknown admin API path")

    @app.get("/admin/{path:path}", include_in_schema=False)
    async def console(path: str) -> Response:
        found = _static_file(static_dir, path) if path else None
        if found is not None:
            cache = IMMUTABLE if path.startswith("assets/") else "no-cache"
            return FileResponse(found, headers={"Cache-Control": cache})
        if path and "." in path.rsplit("/", 1)[-1]:
            raise AdminError(404, "agentgw_admin_not_found", "not found")
        index = _static_file(static_dir, "index.html")
        if index is None:
            return HTMLResponse(PLACEHOLDER, headers={"Cache-Control": "no-cache"})
        return FileResponse(index, headers={"Cache-Control": "no-cache"})  # SPA route
