"""FastAPI application factory for the ACI gateway."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from aci_gateway import errors
from aci_gateway.ciba import CibaClient, HttpCibaClient
from aci_gateway.config_history import AuditSigner
from aci_gateway.config import GatewayConfig, McpUpstream, RestUpstream
from aci_gateway.config_manager import ConfigManager
from aci_gateway.directory import HttpKeyDirectoryFetcher, KeyDirectoryFetcher
from aci_gateway.dpop import DpopVerifier
from aci_gateway.executor import ToolExecutor
from aci_gateway.identity import AgentVerifier
from aci_gateway.metering import UsageMeter
from aci_gateway.observability import Observability, install_observability
from aci_gateway.pipeline import McpPipeline, PipelineDeps
from aci_gateway.plugin import PLUGIN_API_VERSION, PluginContext, PluginHost, load_plugins
from aci_gateway.policy import ToolPolicy
from aci_gateway.ratelimit import RpmLimiter
from aci_gateway.receipts import ReceiptIssuer
from aci_gateway.state import (
    StateStore,
    StateStoreError,
    build_state_store,
    check_worker_safety,
    memory_lock_path,
    nonce_capacity,
)
from aci_gateway.storage import Database
from aci_gateway.tokens import AsJwksProvider, TokenVerifier
from aci_gateway.tool_call import ToolCallHandler
from aci_gateway.transaction import TransactionRunner
from aci_gateway.upstream.mcp import McpUpstreamClient
from aci_gateway.upstream.rest import RestUpstreamClient
from aci_gateway.wellknown import RECEIPT_KEYS_PATH, build_manifest, build_resource_metadata

Clock = Callable[[], float]
VERSION = "0.2.0"


def _open_db(cfg: GatewayConfig) -> Database:
    path = cfg.metering.db_path
    return Database(path if path == ":memory:" else cfg.resolve_path(path))


@dataclass(frozen=True)
class _Runtime:
    """Long-lived dependencies shared by every config snapshot (restart-only settings)."""

    client: httpx.AsyncClient
    fetcher: KeyDirectoryFetcher
    clock: Clock
    db: Database
    store: StateStore
    ciba_override: CibaClient | None  # tests inject a fake; otherwise built per snapshot (A5)
    receipts: ReceiptIssuer
    jwks: AsJwksProvider
    audit_signer: AuditSigner  # A3: config audit rows signed with the receipt key


@dataclass(frozen=True)
class _Live:
    """Derived objects for one config snapshot; a hot reload builds a new one."""

    config: GatewayConfig
    pipeline: McpPipeline
    transactions: TransactionRunner
    manifest: dict[str, Any]
    resource_metadata: dict[str, Any]


def _build_tool_calls(
    cfg: GatewayConfig, rt: _Runtime, policy: ToolPolicy
) -> tuple[ToolCallHandler, McpUpstreamClient | None, TransactionRunner]:
    up = cfg.upstream
    rest = (RestUpstreamClient(up, rt.client, cfg.metering.billable_http_status)
            if isinstance(up, RestUpstream) else None)
    mcp = McpUpstreamClient(up, rt.client) if isinstance(up, McpUpstream) else None
    executor = ToolExecutor(UsageMeter(cfg.metering, rt.db, rt.clock), rest=rest, mcp=mcp)
    transactions = TransactionRunner(cfg=cfg, store=rt.store, executor=executor,
                                     receipts=rt.receipts, ciba=_ciba_for(cfg, rt),
                                     clock=rt.clock)
    handler = ToolCallHandler(policy=policy, executor=executor, transactions=transactions,
                              resource_metadata_url=cfg.resource_metadata_url)
    return handler, mcp, transactions


def _ciba_for(cfg: GatewayConfig, rt: _Runtime) -> CibaClient | None:
    """A5: poll interval / timeout come from this snapshot; the runner (and so every in-flight
    transaction it owns) keeps the client it was built with, while its in-flight TTL is
    computed from the same snapshot."""
    if rt.ciba_override is not None:
        return rt.ciba_override
    ciba_cfg = cfg.authorization.ciba
    return HttpCibaClient(ciba_cfg, rt.client, clock=rt.clock) if ciba_cfg is not None else None


def _build_live(cfg: GatewayConfig, rt: _Runtime) -> _Live:
    policy = ToolPolicy(cfg.tools)
    tool_calls, mcp, transactions = _build_tool_calls(cfg, rt, policy)
    deps = PipelineDeps(
        cfg=cfg,
        agents=AgentVerifier(cfg.agents, cfg.signature, rt.fetcher, rt.clock, rt.store),
        tokens=TokenVerifier(cfg, rt.jwks, rt.clock),
        agent_limiter=RpmLimiter(rt.store, cfg.limits.rpm_per_agent, "agent"),
        user_limiter=RpmLimiter(rt.store, cfg.limits.rpm_per_user, "user"),
        policy=policy,
        tool_calls=tool_calls,
        dpop=DpopVerifier(cfg, rt.store, rt.clock),
        mcp=mcp,
    )
    return _Live(cfg, McpPipeline(deps), transactions, build_manifest(cfg),
                 build_resource_metadata(cfg))


class LiveGateway:
    """Current derived objects plus every runner that may still own a detached transaction."""

    def __init__(self, rt: _Runtime, config: GatewayConfig) -> None:
        self.runtime = rt
        self.current = _build_live(config, rt)
        self._runners = [self.current.transactions]

    def prepare(self, config: GatewayConfig) -> Callable[[], None]:
        """ConfigManager hook: build everything first (may raise), swap in commit()."""
        live = _build_live(config, self.runtime)

        def commit() -> None:
            self._runners = [r for r in self._runners if r.in_flight] + [live.transactions]
            reconfigure = getattr(self.runtime.fetcher, "reconfigure", None)
            if callable(reconfigure):
                reconfigure(config.directory)
            self.current = live

        return commit

    async def drain(self) -> None:
        for runner in list(self._runners):
            await runner.drain()


def _nonce_capacity(cfg: GatewayConfig) -> int:
    """R8: size the memory nonce cache from config (agreed with ops)."""
    agents = cfg.agents
    count = max(len(agents.allowed_directories), 1) if agents.registered_only else 1000
    ttl = max(2 * cfg.signature.max_age_s, 60)
    return nonce_capacity(cfg.limits.rpm_per_agent, count, ttl)


async def _state_error_handler(_request: Request, _exc: Exception) -> Response:
    return errors.state_unavailable().to_response()


def _build_runtime(config: GatewayConfig, client: httpx.AsyncClient,
                   fetcher: KeyDirectoryFetcher | None, clock: Clock, store: StateStore,
                   ciba: CibaClient | None, db: Database) -> _Runtime:
    fetcher = fetcher or HttpKeyDirectoryFetcher(
        client,
        clock=clock,
        allow_insecure_http=config.dev.allow_insecure_http,
        allow_private_ips=config.dev.allow_private_ips,
        directory=config.directory,  # Phase 3: signed directory responses
    )
    key_json = config.resolve_path(config.receipts.signing_key_file).read_text(encoding="utf-8")
    receipts = ReceiptIssuer(key_json, config.public_base_url, db, clock)
    jwks = AsJwksProvider(config.authorization, config, client, clock)
    return _Runtime(client, fetcher, clock, db, store, ciba, receipts, jwks,
                    AuditSigner(key_json))


def create_app(
    config: GatewayConfig,
    *,
    http_client: httpx.AsyncClient | None = None,
    directory_fetcher: KeyDirectoryFetcher | None = None,
    clock: Clock | None = None,
    state_store: StateStore | None = None,
    ciba_client: CibaClient | None = None,
    plugin_host: PluginHost | None = None,
) -> FastAPI:
    """Build the gateway app. Inject http_client / directory_fetcher / clock / state_store /
    ciba_client / plugin_host in tests (no network needed)."""
    clock = clock or time.time
    plugins = plugin_host or load_plugins(config)  # a named but missing plugin fails here
    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(follow_redirects=False)
    db = _open_db(config)
    owns_store = state_store is None
    if owns_store:
        check_worker_safety(config)  # P11: memory state + several workers -> refuse to start
    store = state_store or build_state_store(config.state, clock,
                                             max_nonces=_nonce_capacity(config),
                                             lock_path=memory_lock_path(config))  # N5
    rt = _build_runtime(config, client, directory_fetcher, clock, store, ciba_client, db)
    live = LiveGateway(rt, config)
    obs = Observability.create(config, db=db, clock=clock, store=store, fetcher=rt.fetcher,
                               receipt_jwks=rt.receipts.public_jwks())
    manager = ConfigManager(config, clock=clock, prepare=live.prepare,
                            audit_signer=rt.audit_signer)
    manager.set_observer(obs)  # aci_config_version_info + config_change events
    app = FastAPI(title=f"ACI gateway — {config.service.name}",
                  lifespan=_lifespan(live, manager, plugins, obs, client if owns_client else None,
                                     store if owns_store else None, db))
    app.add_exception_handler(errors.AciError, errors.aci_error_handler)
    app.add_exception_handler(StateStoreError, _state_error_handler)
    install_observability(app, obs, mcp_path=config.mcp_path)
    app.state.observability = obs
    app.state.db = db
    app.state.config = config  # startup snapshot; current one: config_manager.current().config
    app.state.config_manager = manager
    app.state.transactions = live
    app.state.plugins = plugins
    _register_routes(app, live)
    return app


def _lifespan(live: LiveGateway, manager: ConfigManager, plugins: PluginHost,
              obs: Observability, client: httpx.AsyncClient | None, store: StateStore | None, db: Database) -> Any:
    build_info = {"version": VERSION, "plugin_api": PLUGIN_API_VERSION}

    def context(host: PluginHost) -> PluginContext:
        return PluginContext(config_manager=manager, metrics=obs.metrics.registry,
                             events=obs.events, queries=obs.queries, build_info=build_info,
                             _host=host)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            await obs.start()
            await plugins.start(context)
            yield
        finally:
            await plugins.stop()
            await live.drain()  # detached upstream calls finish and store their outcome
            if client is not None:
                await client.aclose()
            if store is not None:
                await store.aclose()
            manager.close()
            await obs.stop()
            db.close()

    return lifespan


def _register_routes(app: FastAPI, live: LiveGateway) -> None:
    cfg = live.current.config  # mcp_path and the receipt key are restart-only
    receipt_keys = live.runtime.receipts.public_jwks()

    @app.post(cfg.mcp_path)
    async def mcp_post(request: Request) -> Response:
        return await live.current.pipeline.handle(request)  # snapshot pinned per request

    @app.get(cfg.mcp_path)
    async def mcp_get() -> Response:
        return JSONResponse(
            {"error": "aci_bad_request", "message": "SSE stream not supported; use POST"},
            status_code=405,
            headers={"Allow": "POST"},
        )

    @app.get("/.well-known/aci.json")
    async def aci_manifest() -> dict[str, Any]:
        return live.current.manifest

    @app.get("/.well-known/oauth-protected-resource")
    @app.get("/.well-known/oauth-protected-resource" + cfg.mcp_path)
    async def oauth_protected_resource() -> dict[str, Any]:
        return live.current.resource_metadata

    @app.get(RECEIPT_KEYS_PATH)
    async def receipt_keys_doc() -> dict[str, Any]:
        return receipt_keys

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}
