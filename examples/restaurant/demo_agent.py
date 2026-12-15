"""Demo AI agent: discovers the service, signs every request (RFC 9421) and books a table.

Phase 1: discovery -> user token -> initialize -> tools/list -> search -> create (signed receipt).
Phase 2 (L3): DPoP-bound token, CIBA step-up approved on the (mock) user phone, Idempotency-Key
replay returning the same receipt, RAR over-limit rejection with a denied receipt, CIBA denial
with a denied receipt, bound token misused as Bearer, insufficient scope, cancel.

Usage: python demo_agent.py [--gateway http://127.0.0.1:8000] [--date 2026-12-24]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import agentgw_core
import httpx

from aci_client import (
    FOREIGN_DIRECTORY_URL,
    UNSIGNED_DIRECTORY_URL,
    SignedMcpClient,
    new_idempotency_key,
)
from mint_token import DEFAULT_RAR, mint_token

HERE = Path(__file__).resolve().parent
MOCK_AS = "http://127.0.0.1:9200"


def step(title: str) -> None:
    print(f"\n=== {title} ===")


def show(data: Any) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2))


def fail(message: str) -> None:
    print(f"DEMO FAILED: {message}", file=sys.stderr)
    sys.exit(1)


def expect_ok(resp: httpx.Response) -> dict[str, Any]:
    if resp.status_code != 200 or "error" in resp.json():
        fail(f"unexpected response {resp.status_code}: {resp.text}")
    return resp.json()["result"]


def expect_error(resp: httpx.Response, status: int, error: str) -> dict[str, Any]:
    body = resp.json()
    if resp.status_code != status or body.get("error") != error:
        fail(f"expected {status} {error}, got {resp.status_code}: {resp.text}")
    print(resp.status_code, body["error"], "-", body.get("message"))
    return body


def verify_receipt(gateway: str, jws: str) -> dict[str, Any]:
    keys = httpx.get(f"{gateway}/.well-known/aci-receipt-keys.json").text
    header, payload = agentgw_core.jws_verify(jws, keys, ["EdDSA"])
    if json.loads(header).get("typ") != "aci-receipt+jwt":
        fail("not an ACI receipt")
    return json.loads(payload)


def discover(gateway: str) -> tuple[dict[str, Any], dict[str, Any]]:
    step("1. Discovery: /.well-known/aci.json")
    manifest = httpx.get(f"{gateway}/.well-known/aci.json").json()
    show({k: manifest[k] for k in ("aci_version", "service", "mcp", "limits")})
    step("2. Resource metadata (RFC 9728)")
    prm = httpx.get(manifest["authorization"]["resource_metadata"]).json()
    show(prm)
    return manifest, prm


def booking_args(client: SignedMcpClient, date: str) -> dict[str, Any]:
    step("5. tools/call reservation.search")
    found = expect_ok(client.tool("reservation.search", {"date": date, "party_size": 2}))
    show(found["structuredContent"])
    slot = found["structuredContent"]["slots"][-1]
    return {"date": date, "time": slot, "party_size": 2, "name": "김에이전트", "deposit": 30000}


def book_with_step_up(client: SignedMcpClient, gateway: str, args: dict[str, Any]) -> str:
    key = new_idempotency_key("booking")
    step(f"6. reservation.create (Idempotency-Key {key}) -> CIBA step-up on the user's phone")
    resp = client.tool("reservation.create", args, idempotency_key=key)
    created = expect_ok(resp)
    phone = httpx.get(f"{MOCK_AS}/requests/last").json()
    print(f"phone showed (gateway-rendered binding_message): {phone['binding_message']!r}")
    show(created["structuredContent"])
    jws = created["_meta"]["aci/receipt"]
    receipt = verify_receipt(gateway, jws)
    step("7. Signed receipt (approval + idempotency_key)")
    show(receipt)
    if receipt["approval"]["status"] != "approved" or receipt["idempotency_key"] != key:
        fail("receipt lacks the approval / idempotency_key")
    step("8. Retry with the same Idempotency-Key -> stored response, same receipt")
    again = client.tool("reservation.create", args, idempotency_key=key)
    if again.headers.get("idempotent-replayed") != "true" or \
            again.json()["result"]["_meta"]["aci/receipt"] != jws:
        fail("idempotent replay did not return the same receipt")
    print("Idempotent-Replayed: true, receipt identical:", again.headers["aci-receipt"] == jws)
    return str(created["structuredContent"]["id"])


def denied_receipt(gateway: str, body: dict[str, Any]) -> None:
    receipt = verify_receipt(gateway, body["receipt"])
    print("denied receipt:", {k: receipt[k] for k in ("tool", "result", "reason", "approval")})
    if receipt["result"] != "denied":
        fail("expected a denied receipt")


def limits_and_denials(client: SignedMcpClient, gateway: str, args: dict[str, Any]) -> None:
    limit = DEFAULT_RAR[0]["max_amount"]["value"]
    step(f"9. RAR limit: deposit 80,000 > authorized max {limit:,} KRW -> 403")
    over = client.tool("reservation.create", {**args, "deposit": 80000},
                       idempotency_key=new_idempotency_key("over"))
    body = expect_error(over, 403, "aci_limit_exceeded")
    print("remaining:", body["remaining"])
    denied_receipt(gateway, body)
    step("10. CIBA: the user taps 'deny' on the phone -> 403 + denied receipt")
    httpx.post(f"{MOCK_AS}/control", json={"decision": "deny"})
    try:
        resp = client.tool("reservation.create", {**args, "party_size": 4},
                           idempotency_key=new_idempotency_key("deny"))
    finally:
        httpx.post(f"{MOCK_AS}/control", json={"decision": "approve"})
    denied_receipt(gateway, expect_error(resp, 403, "aci_step_up_denied"))
    step("11. DPoP-bound token sent as plain Bearer (stolen token) -> 401")
    stolen = client.tool("reservation.search", {"date": args["date"]}, dpop=False)
    expect_error(stolen, 401, "aci_token_invalid")
    print("WWW-Authenticate:", stolen.headers.get("www-authenticate"))


def untrusted_directories(endpoint: str, token: str, agent_key: str, dpop_key: str) -> None:
    """Phase 3: the same agent key, served by a directory whose RESPONSE is not signed with it."""
    cases = (("14. Key directory response without a signature -> 401", UNSIGNED_DIRECTORY_URL),
             ("15. Key directory signed by a different key -> 401", FOREIGN_DIRECTORY_URL))
    for title, url in cases:
        step(title)
        client = SignedMcpClient(endpoint, token, agent_key, dpop_key, directory_url=url)
        body = expect_error(client.call("tools/list"), 401, "aci_signature_invalid")
        print("detail:", body.get("detail"))


def main() -> None:
    parser = argparse.ArgumentParser(description="ACI demo agent")
    parser.add_argument("--gateway", default="http://127.0.0.1:8000")
    parser.add_argument("--date", default="2026-12-24")
    args = parser.parse_args()
    manifest, prm = discover(args.gateway)
    dpop_key = (HERE / "keys" / "agent-dpop.jwk.json").read_text(encoding="utf-8")
    jkt = agentgw_core.jwk_thumbprint(agentgw_core.public_jwk(dpop_key))
    step("3. User authorization: DPoP-bound token (cnf.jkt) with a RAR purchase limit")
    token = mint_token(resource=prm["resource"], cnf_jkt=jkt, authorization_details=DEFAULT_RAR)
    print(f"cnf.jkt={jkt}\nauthorization_details={json.dumps(DEFAULT_RAR, ensure_ascii=False)}")
    agent_key = (HERE / "keys" / "agent.jwk.json").read_text(encoding="utf-8")
    client = SignedMcpClient(manifest["mcp"]["endpoint"], token, agent_key, dpop_key)
    step("4. initialize + tools/list")
    init = expect_ok(client.call("initialize", {"protocolVersion": "2025-06-18",
                                                "capabilities": {},
                                                "clientInfo": {"name": "demo-agent"}}))
    print(f"server: {init['serverInfo']}")
    tools = expect_ok(client.call("tools/list"))["tools"]
    print("tools:", [(t["name"], t["_meta"]["aci/scope"]) for t in tools])
    booking = booking_args(client, args.date)
    reservation_id = book_with_step_up(client, args.gateway, booking)
    limits_and_denials(client, args.gateway, booking)
    step("12. Cancel with a read-only token -> 403 insufficient_scope")
    read_only = mint_token(scope="aci:read", resource=prm["resource"])
    expect_error(client.tool("reservation.cancel", {"reservation_id": reservation_id},
                             token=read_only, dpop=False), 403, "aci_insufficient_scope")
    step("13. tools/call reservation.cancel")
    cancelled = expect_ok(client.tool("reservation.cancel", {"reservation_id": reservation_id},
                                      idempotency_key=new_idempotency_key("cancel")))
    show(cancelled["structuredContent"])
    untrusted_directories(manifest["mcp"]["endpoint"], token, agent_key, dpop_key)
    print("\nDemo completed successfully.")


if __name__ == "__main__":
    main()
