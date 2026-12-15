"""Simulation agents and scenarios for run_sim.sh (DEV ONLY).

Two mock AI agents call the real AgentGW; every scenario states what ACI SHOULD answer and
the result records what it DID answer, so a mismatch shows up as FAIL on the simulator page.

  concierge-a  well-behaved assistant: browse, book with CIBA approval, idempotent retry, cancel
  bargain-b    careless/aggressive agent: over-limit spend, denied approval, stolen token,
               missing scope, tampered body, replayed signature, untrusted directory, burst
"""

from __future__ import annotations

import json
import random
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import agentgw_core
import httpx

from aci_client import (
    AGENT_B_DIRECTORY_URL,
    AGENT_B_UNSIGNED_DIRECTORY_URL,
    DIRECTORY_BASE,
    DIRECTORY_PATH,
    DIRECTORY_URL,
    SignedMcpClient,
    new_idempotency_key,
)
from mint_token import DEFAULT_RAR, mint_token

HERE = Path(__file__).resolve().parent
KEYS = HERE / "keys"
NOT_LISTED_DIRECTORY_URL = DIRECTORY_BASE + "/rogue" + DIRECTORY_PATH  # never in the allowlist
PER_PERSON_DEPOSIT = 15000
BURST_SIZE = 35  # > limits.rpm_per_user (30)
FULL_SCOPE = "aci:read aci:purchase aci:cancel"


@dataclass
class Step:
    label: str
    expect: str
    status: int
    error: str | None
    ok: bool
    ms: int
    note: str = ""


@dataclass
class Result:
    agent: str
    scenario: str
    title: str
    user: str
    started: float
    steps: list[Step] = field(default_factory=list)
    skipped: str | None = None

    @property
    def ok(self) -> bool:
        return all(s.ok for s in self.steps)

    def as_dict(self) -> dict[str, Any]:
        return {"agent": self.agent, "scenario": self.scenario, "title": self.title,
                "user": self.user, "started": self.started, "ok": self.ok,
                "skipped": self.skipped, "ms": sum(s.ms for s in self.steps),
                "steps": [asdict(s) for s in self.steps]}


@dataclass
class AgentCtx:
    name: str
    label: str
    endpoint: str
    gateway: str
    agent_key: str
    dpop_key: str
    directory_url: str
    users: list[str]
    client_id: str
    held: list[tuple[str, str]] = field(default_factory=list)  # (user, reservation id)

    @property
    def jkt(self) -> str:
        return agentgw_core.jwk_thumbprint(agentgw_core.public_jwk(self.dpop_key))

    def token(self, user: str, scope: str = FULL_SCOPE, bound: bool = True) -> str:
        """A fresh user authorization (new grant_id => fresh DEFAULT_RAR budget)."""
        return mint_token(sub=user, scope=scope, actor=f"agent:{self.name}",
                          cnf_jkt=self.jkt if bound else None, client_id=self.client_id,
                          authorization_details=DEFAULT_RAR if bound else None,
                          grant_id=f"g-{uuid.uuid4().hex[:12]}" if bound else None)

    def client(self, token: str, directory_url: str | None = None) -> SignedMcpClient:
        return SignedMcpClient(self.endpoint, token, self.agent_key, self.dpop_key,
                               directory_url=directory_url or self.directory_url)


def _read(name: str) -> str:
    return (KEYS / name).read_text(encoding="utf-8")


def make_agents(gateway: str) -> dict[str, AgentCtx]:
    endpoint = httpx.get(f"{gateway}/.well-known/aci.json", timeout=10).json()["mcp"]["endpoint"]
    return {
        "concierge-a": AgentCtx(
            "concierge-a", "A · 컨시어지 (정상 에이전트)", endpoint, gateway,
            _read("agent.jwk.json"), _read("agent-dpop.jwk.json"), DIRECTORY_URL,
            ["user-a1", "user-a2", "user-a3"], "https://concierge-a.example/client.json"),
        "bargain-b": AgentCtx(
            "bargain-b", "B · 바겐헌터 (공격적·부주의 에이전트)", endpoint, gateway,
            _read("agent-b.jwk.json"), _read("agent-b-dpop.jwk.json"), AGENT_B_DIRECTORY_URL,
            ["user-b1"], "https://bargain-b.example/client.json"),
    }


# --- step helpers -------------------------------------------------------------------------

def _run(res: Result, label: str, expect: tuple[int, str | None],
         send: Callable[[], httpx.Response],
         check: Callable[[httpx.Response], str] | None = None) -> httpx.Response:
    """Send one request and record whether (status, error) matched the expectation."""
    t0 = time.perf_counter()
    resp = send()
    ms = int((time.perf_counter() - t0) * 1000)
    try:
        body = resp.json()
    except ValueError:
        body = {}
    error = body.get("error") if isinstance(body, dict) else None
    if isinstance(error, dict):  # JSON-RPC error object
        error = f"rpc:{error.get('code')} {error.get('message', '')}".strip()
    ok = resp.status_code == expect[0] and error == expect[1]
    note = str(body.get("message", "")) if isinstance(body, dict) and error else ""
    if ok and check is not None:
        problem = check(resp)
        ok, note = not problem, problem or note
    want = f"{expect[0]} {expect[1] or 'OK'}"
    res.steps.append(Step(label, want, resp.status_code, error, ok, ms, note[:300]))
    return resp


def _structured(resp: httpx.Response) -> dict[str, Any]:
    return resp.json()["result"]["structuredContent"]


def _receipt(ctx: AgentCtx, jws: str) -> dict[str, Any]:
    keys = httpx.get(f"{ctx.gateway}/.well-known/aci-receipt-keys.json", timeout=10).text
    _, payload = agentgw_core.jws_verify(jws, keys, ["EdDSA"])
    return json.loads(payload)


def _approved_receipt(ctx: AgentCtx) -> Callable[[httpx.Response], str]:
    def check(resp: httpx.Response) -> str:
        receipt = _receipt(ctx, resp.json()["result"]["_meta"]["aci/receipt"])
        approval = receipt.get("approval") or {}
        return "" if approval.get("status") == "approved" else f"영수증 approval={approval}"
    return check


def _denied_receipt(ctx: AgentCtx) -> Callable[[httpx.Response], str]:
    def check(resp: httpx.Response) -> str:
        jws = resp.json().get("receipt")
        if not jws:
            return "거부 영수증이 응답에 없음"
        result = _receipt(ctx, jws).get("result")
        return "" if result == "denied" else f"영수증 result={result}"
    return check


def _day() -> str:
    return (date.today() + timedelta(days=random.randint(3, 90))).isoformat()


def _search(res: Result, client: SignedMcpClient, day: str, party: int = 2) -> list[str]:
    resp = _run(res, f"예약 가능 시간 조회 {day} {party}명", (200, None),
                lambda: client.tool("reservation.search", {"date": day, "party_size": party}))
    return list(_structured(resp).get("slots", [])) if res.steps[-1].ok else []


def _booking(day: str, slot: str, party: int = 2) -> dict[str, Any]:
    return {"date": day, "time": slot, "party_size": party, "name": "시뮬레이션",
            "deposit": PER_PERSON_DEPOSIT * party}


# --- agent A scenarios ----------------------------------------------------------------------

def a_browse(ctx: AgentCtx, res: Result) -> None:
    client = ctx.client(ctx.token(res.user))
    _run(res, "initialize", (200, None), lambda: client.call("initialize", {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": ctx.name}}))
    _run(res, "tools/list", (200, None), lambda: client.call("tools/list"))
    _search(res, client, _day())


def a_book(ctx: AgentCtx, res: Result) -> None:
    client = ctx.client(ctx.token(res.user))
    day = _day()
    slots = _search(res, client, day)
    if not slots:
        res.skipped = "빈 시간 없음"
        return
    resp = _run(res, "예약 생성 → 사용자 폰 CIBA 승인 → 서명 영수증", (200, None),
                lambda: client.tool("reservation.create", _booking(day, random.choice(slots)),
                                    idempotency_key=new_idempotency_key("sim-book")),
                _approved_receipt(ctx))
    if res.steps[-1].ok:
        ctx.held.append((res.user, str(_structured(resp)["id"])))


def a_idempotent_retry(ctx: AgentCtx, res: Result) -> None:
    client = ctx.client(ctx.token(res.user))
    day = _day()
    slots = _search(res, client, day)
    if not slots:
        res.skipped = "빈 시간 없음"
        return
    args, key = _booking(day, slots[0]), new_idempotency_key("sim-retry")
    first = _run(res, "예약 생성 (1회차)", (200, None),
                 lambda: client.tool("reservation.create", args, idempotency_key=key))
    if not res.steps[-1].ok:
        return
    ctx.held.append((res.user, str(_structured(first)["id"])))

    def same_receipt(resp: httpx.Response) -> str:
        if resp.headers.get("idempotent-replayed") != "true":
            return "Idempotent-Replayed 헤더 없음 (재실행된 것으로 보임)"
        if resp.headers.get("aci-receipt") != first.headers.get("aci-receipt"):
            return "영수증이 1회차와 다름"
        return ""
    _run(res, "같은 Idempotency-Key 로 재시도 → 저장된 응답 재생", (200, None),
         lambda: client.tool("reservation.create", args, idempotency_key=key), same_receipt)


def a_cancel(ctx: AgentCtx, res: Result) -> None:
    if not ctx.held:
        res.skipped = "취소할 예약 없음"
        return
    user, rid = ctx.held.pop(0)
    res.user = user
    client = ctx.client(ctx.token(user))
    _run(res, f"예약 취소 {rid}", (200, None),
         lambda: client.tool("reservation.cancel", {"reservation_id": rid},
                             idempotency_key=new_idempotency_key("sim-cancel")))


# --- agent B scenarios ----------------------------------------------------------------------

def b_search(ctx: AgentCtx, res: Result) -> None:
    _search(res, ctx.client(ctx.token(res.user)), _day(), party=random.randint(1, 6))


def b_over_limit(ctx: AgentCtx, res: Result) -> None:
    client = ctx.client(ctx.token(res.user))
    args = {**_booking(_day(), "19:30"), "deposit": 80000}
    _run(res, "예약금 80,000원 결제 (위임 한도 50,000원 초과)", (403, "aci_limit_exceeded"),
         lambda: client.tool("reservation.create", args,
                             idempotency_key=new_idempotency_key("sim-over")),
         _denied_receipt(ctx))


def b_ciba_denied(ctx: AgentCtx, res: Result) -> None:
    res.user = "user-b2-deny"  # mock AS: this user's phone always taps "deny"
    client = ctx.client(ctx.token(res.user))
    _run(res, "예약 생성 → 사용자가 폰에서 거부 (3회 연속 거부면 10분 쿨다운)",
         (403, "aci_step_up_denied"),
         lambda: client.tool("reservation.create", _booking(_day(), "18:00"),
                             idempotency_key=new_idempotency_key("sim-deny")))


def b_bearer_misuse(ctx: AgentCtx, res: Result) -> None:
    client = ctx.client(ctx.token(res.user))
    _run(res, "DPoP 바인딩 토큰을 Bearer 로 전송 (탈취 토큰 흉내)", (401, "aci_token_invalid"),
         lambda: client.tool("reservation.search", {"date": _day()}, dpop=False))


def b_insufficient_scope(ctx: AgentCtx, res: Result) -> None:
    client = ctx.client(ctx.token(res.user, scope="aci:read", bound=False))
    _run(res, "조회 전용 토큰으로 예약 취소 시도", (403, "aci_insufficient_scope"),
         lambda: client.tool("reservation.cancel", {"reservation_id": "R0000"}, dpop=False))


def b_tampered_body(ctx: AgentCtx, res: Result) -> None:
    client = ctx.client(ctx.token(res.user))
    body, headers = client.prepare("tools/call", {"name": "reservation.search",
                                                  "arguments": {"date": _day()}})
    forged = body.replace(b"reservation.search", b"reservation.cancel")
    _run(res, "서명 후 본문 변조 (Content-Digest 불일치)", (401, "aci_signature_invalid"),
         lambda: client.send(forged, headers))


def b_signature_replay(ctx: AgentCtx, res: Result) -> None:
    client = ctx.client(ctx.token(res.user))
    body, headers = client.prepare("tools/call", {"name": "reservation.search",
                                                  "arguments": {"date": _day()}})
    _run(res, "서명된 요청 1회 전송", (200, None), lambda: client.send(body, headers))
    _run(res, "같은 요청을 그대로 재전송 (nonce 재사용)", (401, "aci_signature_replay"),
         lambda: client.send(body, headers))


def b_unsigned_directory(ctx: AgentCtx, res: Result) -> None:
    client = ctx.client(ctx.token(res.user), directory_url=AGENT_B_UNSIGNED_DIRECTORY_URL)
    _run(res, "서명 없는 키 디렉터리 응답", (401, "aci_signature_invalid"),
         lambda: client.call("tools/list"))


def b_unlisted_directory(ctx: AgentCtx, res: Result) -> None:
    client = ctx.client(ctx.token(res.user), directory_url=NOT_LISTED_DIRECTORY_URL)
    _run(res, "등록되지 않은 에이전트 디렉터리", (403, "aci_agent_not_allowed"),
         lambda: client.call("tools/list"))


def b_burst(ctx: AgentCtx, res: Result) -> None:
    res.user = "user-b3-burst"
    client = ctx.client(ctx.token(res.user))
    day = _day()
    t0 = time.perf_counter()
    codes = [client.tool("reservation.search", {"date": day}).status_code
             for _ in range(BURST_SIZE)]
    ms = int((time.perf_counter() - t0) * 1000)
    limited, passed = codes.count(429), codes.count(200)
    res.steps.append(Step(
        f"사용자 1명에 조회 {BURST_SIZE}회 연속 (한도 30회/분)", "429 aci_rate_limited 포함",
        429 if limited else 200, "aci_rate_limited" if limited else None, limited > 0, ms,
        f"200={passed} 429={limited} 기타={len(codes) - passed - limited}"))


@dataclass(frozen=True)
class Scenario:
    key: str
    title: str
    run: Callable[[AgentCtx, Result], None]
    weight: float


SCENARIOS: dict[str, list[Scenario]] = {
    "concierge-a": [
        Scenario("browse", "둘러보기 (initialize·tools/list·조회)", a_browse, 3),
        Scenario("book", "예약 + CIBA 승인 + 서명 영수증", a_book, 3),
        Scenario("retry", "멱등 재시도 (같은 영수증)", a_idempotent_retry, 1),
        Scenario("cancel", "예약 취소", a_cancel, 2),
    ],
    "bargain-b": [
        Scenario("search", "조회 (정상)", b_search, 3),
        Scenario("over_limit", "한도 초과 결제", b_over_limit, 2),
        Scenario("ciba_denied", "사용자가 결제 거부", b_ciba_denied, 1),
        Scenario("bearer", "탈취 토큰 사용", b_bearer_misuse, 1),
        Scenario("scope", "권한 범위 밖 호출", b_insufficient_scope, 1),
        Scenario("tamper", "본문 변조", b_tampered_body, 1),
        Scenario("replay", "서명 재전송", b_signature_replay, 1),
        Scenario("unsigned_dir", "서명 없는 키 디렉터리", b_unsigned_directory, 0.5),
        Scenario("unlisted_dir", "미등록 에이전트", b_unlisted_directory, 0.5),
        Scenario("burst", "요청 폭주", b_burst, 0.3),
    ],
}


def pick(agent: str, key: str | None = None) -> Scenario:
    options = SCENARIOS[agent]
    if key is not None:
        return next(s for s in options if s.key == key)
    return random.choices(options, weights=[s.weight for s in options])[0]


def run_scenario(ctx: AgentCtx, scenario: Scenario) -> Result:
    res = Result(ctx.name, scenario.key, scenario.title, random.choice(ctx.users), time.time())
    try:
        scenario.run(ctx, res)
    except Exception as exc:  # surface crashes as a failed step instead of killing the loop
        res.steps.append(Step("예외 발생", "-", 0, type(exc).__name__, False, 0, str(exc)[:300]))
    return res
