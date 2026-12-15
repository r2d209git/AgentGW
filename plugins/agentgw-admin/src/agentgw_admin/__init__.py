"""AgentGW admin console plugin (entry point `agentgw.plugins: admin = agentgw_admin:plugin`)."""

from __future__ import annotations

from agentgw.plugin import PLUGIN_API_VERSION, PluginContext
from pydantic import BaseModel

from agentgw_admin.app import build_admin_app
from agentgw_admin.config import AdminConfig

__version__ = "0.1.0"


class AdminPlugin:
    name = "admin"
    requires_api = PLUGIN_API_VERSION

    def config_model(self) -> type[BaseModel]:
        return AdminConfig

    async def start(self, ctx: PluginContext, cfg: BaseModel) -> None:
        if not isinstance(cfg, AdminConfig):  # pragma: no cover - core validates with our model
            raise TypeError("admin plugin expects AdminConfig")
        ctx.add_listener(build_admin_app(ctx, cfg), cfg.bind, cfg.tls)

    async def stop(self) -> None:
        """The listener is stopped by core's PluginHost."""


plugin = AdminPlugin()

__all__ = ["AdminConfig", "AdminPlugin", "build_admin_app", "plugin"]
