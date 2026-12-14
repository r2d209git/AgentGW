"""Discovery documents: ACI manifest, RFC 9728 resource metadata, receipt keys."""

from __future__ import annotations

from typing import Any

from aci_gateway.config import SUPPORTED_ACI_VERSIONS, GatewayConfig

RECEIPT_KEYS_PATH = "/.well-known/aci-receipt-keys.json"
RECEIPT_ALG = "EdDSA"


def build_manifest(cfg: GatewayConfig) -> dict[str, Any]:
    """ACI manifest (/.well-known/aci.json), proposal §05 shape."""
    manifest: dict[str, Any] = {
        "aci_version": SUPPORTED_ACI_VERSIONS[-1],
        "service": {"name": cfg.service.name, "operator": cfg.service.operator},
        "mcp": {"endpoint": cfg.resource, "transport": "streamable-http"},
        "identity": {
            "agent_auth": ["http-message-signatures"],
            "registered_agents_only": cfg.agents.registered_only,
        },
        "authorization": {
            "resource_metadata": cfg.resource_metadata_url,
            "scopes": {
                name: info.model_dump(exclude_none=True)
                for name, info in cfg.authorization.scopes.items()
            },
        },
        "accounting": {
            "metering": {"unit": "tool_call", "price_krw": dict(cfg.metering.price_krw)},
            "payment_adapters": [],
        },
        "receipts": {
            "format": "jws",
            "alg": RECEIPT_ALG,
            "jwks_uri": cfg.public_base_url + RECEIPT_KEYS_PATH,
            "retention_days": cfg.receipts.retention_days,
        },
        "limits": {
            "rpm_per_agent": cfg.limits.rpm_per_agent,
            "rpm_per_user": cfg.limits.rpm_per_user,
        },
    }
    if cfg.service.terms:
        manifest["terms"] = cfg.service.terms
    return manifest


def build_resource_metadata(cfg: GatewayConfig) -> dict[str, Any]:
    """RFC 9728 OAuth 2.0 Protected Resource Metadata."""
    return {
        "resource": cfg.resource,
        "authorization_servers": list(cfg.authorization.authorization_servers),
        "scopes_supported": list(cfg.authorization.scopes),
        "bearer_methods_supported": ["header"],
        "resource_name": cfg.service.name,
        "resource_documentation": cfg.public_base_url + "/.well-known/aci.json",
    }
