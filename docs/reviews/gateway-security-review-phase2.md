# ACI Gateway — Phase-2 보안 재리뷰

- 리뷰어: `secreview` (읽기 전용, 코드 수정 없음)
- 대상: 라이브 코드 `gateway/src/aci_gateway/*`(L3: DPoP, Idempotency, RAR, CIBA, 거부 영수증, StateStore memory/Redis, directory 캐시·DNS pinning, R1~R11 수정)와 `core/aci-core` 중 `dpop.rs`, `jcs`(`canonical_json`), `nonce.rs`
- 기준 계약: `docs/design/gateway-architecture.md`의 Phase 2와 "Security review fixes" R1~R11
- 경로는 `gateway/src/aci_gateway/` 기준이고, 줄 번호는 리뷰 시점(2026-12-14) 코드 기준입니다.
- 검증 방법: 모든 발견은 코드 경로를 끝까지 따라가 확인했습니다. **[PoC]** 표시는 라이브 코드에서 재현한 항목입니다.
  재현에는 `gateway/tests/conftest.py` 픽스처를 그대로 썼고, 스크립트는
  `scratchpad/secreview-tmp/p2/test_p2.py`(발견 재현, 8/8 통과)와 `test_rcheck.py`(R1~R4 회귀, 4/4 통과)입니다.
  기존 스위트(`gateway/tests`)도 262 passed로 확인했습니다.
  `PLAUSIBLE`은 코드 경로는 확인했지만, 악용 여부가 배포 형태나 AS·업스트림 동작에 달린 항목입니다.

## 요약

| # | 심각도 | 제목 |
|---|---|---|
| 1 | HIGH | 업스트림 타임아웃(결과 불명) 시 RAR 한도를 돌려주고 멱등 키도 풀어서, 실제 결제 총액이 `max_amount`를 넘고 같은 결제가 두 번 실행됨 [PoC] |
| 2 | MEDIUM | 메모리 StateStore의 멱등성 맵(100k)이 24시간짜리 "거부 확정" 항목으로 가득 차면, 모든 사용자의 mutating 호출이 503 [PoC] |
| 3 | MEDIUM | `mutating: false`인 도구가 step-up/amount scope를 쓰면 CIBA·RAR·멱등성·영수증을 모두 건너뜀(설정 검증 누락) [PoC] |
| 4 | MEDIUM | R6 부분 수정: `additionalProperties: false`가 최상위 객체에만 적용되어, 중첩 객체로 임의 필드가 업스트림에 전달됨 [PoC] |
| 5 | MEDIUM (설계) | RAR 사용량을 토큰 `jti`별로 세기 때문에, 토큰을 재발급(refresh)하면 `max_amount`·`max_uses`가 초기화됨 |
| 6 | MEDIUM (`registered_only: false`일 때만) | 공격자가 고른 디렉터리 URL이 전역 fetch 예산(초당 1회, burst 60)을 소진시켜, 정상 에이전트의 키 갱신이 거부되고 fail-closed [PoC] |
| 7 | LOW | JCS가 2^53보다 큰 정수를 접어서, 서로 다른 인자의 멱등 fingerprint·`args_sha256`이 같아짐(다른 작업의 응답이 replay됨) [PoC] |
| 8 | LOW | 변경 커밋 뒤 `idem_complete`가 실패하면(Redis 장애) 클라이언트는 503을 받고, 키가 24시간 `in_flight`로 남아 영수증을 다시 받을 수 없음 [PoC] |
| 9 | LOW | CIBA 승인 요청 폭주(push fatigue): mutating 호출마다 사용자 기기에 승인 요청이 감(사용자당 분당 최대 30건) |
| 10 | LOW | CIBA 오류 시 내부 상세(`{exc}`, AS 오류 문자열)가 클라이언트 응답에 노출됨 |
| 11 | LOW (PLAUSIBLE) | 메모리 백엔드를 여러 워커로 띄우면 멱등성·RAR·nonce가 프로세스마다 따로 있어 한도와 재전송 방어가 무력화됨. 이를 막는 시작 시 검사가 없음 |

건수: CRITICAL 0 · HIGH 1 · MEDIUM 5 · LOW 5 (총 11건)

검토했지만 문제를 찾지 못한 항목은 문서 끝의 "확인 완료"에 정리했습니다.

---

## 1. HIGH — 결과가 불명확한 업스트림 실패에서 RAR 한도를 반환함 → 한도 초과 결제·중복 실행 [PoC]

**위치:** `transaction.py:98-105`(`_transact`: `AciError`가 나면 `rar.release`), `transaction.py:80-86`(`run`: receipt가 없는 `AciError`면 `idem.abort`),
`upstream/http.py:79-80`(타임아웃 → 504 `AciError`), `upstream/rest.py:179-180`(청구 대상이 아닌 4xx·5xx → `AciError`).

**원인:** 504(타임아웃)와 502(연결 끊김, 5xx)는 업스트림이 **이미 커밋했을 수도 있는** 결과 불명 상태입니다. 그런데 게이트웨이는
이를 "아무것도 사지 않음"으로 보고 소비한 한도를 되돌리고 멱등 키도 지웁니다.

**재현(PoC `test_timeout_releases_limit`):** 토큰의 RAR 조건은 `max_amount 100000 KRW`입니다. 업스트림이 첫 번째
`POST /reservations`(deposit 60000)를 커밋한 뒤 응답 전에 `ReadTimeout`이 납니다. 결과는 504이고, 한도는 반환되고
멱등 키 `"k1"`은 삭제됩니다. 에이전트가 같은 키로 재시도하면 새 요청으로 처리되어 다시 60000을 소비하고 200을 받습니다.
결과: **업스트림 실제 커밋 [60000, 60000] = 120000 > 100000**인데, 한도 저장소에는 `used_amount=60000`으로 남습니다.
예약금이 두 번 결제됐지만 영수증은 하나뿐입니다.

```python
def up(req):                      # upstream commits, then the response is lost
    if req.url.path == "/reservations":
        committed.append(json.loads(req.content)["deposit"])
        if len(committed) == 1:
            raise httpx.ReadTimeout("response lost", request=req)
        return httpx.Response(201, json={"id": "r-2", "status": "confirmed"})
r1 = await env.call_tool("reservation.create", args, idempotency_key='"k1"')  # 504
r2 = await env.call_tool("reservation.create", args, idempotency_key='"k1"')  # 200
assert sum(committed) == 120000 > 100000
```

**영향:** RAR `max_amount`·`max_uses`는 사용자가 에이전트에 위임한 지출의 상한선입니다. 업스트림이 느려지거나
(부하, 공격자가 유도한 지연) 응답이 끊길 때마다 상한을 넘을 수 있습니다. 악의적인 에이전트라면 응답이 늦을 만한 시점을 골라
반복 재시도로 한도를 우회할 수 있습니다.

**수정 제안:**
- 결과가 불명확한 실패(타임아웃, 연결 끊김, 응답 수신 후 5xx)에서는 **한도를 반환하지 말고** 멱등 키를 `unknown` 같은
  최종 상태로 저장합니다. 같은 키로 재시도하면 409/`aci_upstream_outcome_unknown`을 반환하고, 운영자 대사(reconciliation)
  또는 업스트림 조회 API로 확정합니다.
- 연결 전에 실패한 경우(`ConnectError`, DNS 오류, 요청 전송 전 오류)만 "아무것도 실행되지 않음"으로 보고 반환합니다.
- 계약서의 "Upstream timeout → idem_abort" 문구도 함께 고쳐야 합니다. 업스트림에 Idempotency-Key를 전달해
  업스트림 쪽에서도 중복 실행을 막는 방식을 권장합니다.

## 2. MEDIUM — 메모리 멱등성 저장소가 가득 차면 모든 mutating 호출이 503 [PoC]

**위치:** `state/memory.py:24,83,92`(`_idem`의 `max_keys=100_000`), `state/memory.py:58-62`(가득 차면 `StateStoreError`),
`transaction.py:80-88`(거부 영수증이 붙은 응답은 "최종"으로 24시간 저장), `app.py:99-100`(→ 503 `aci_unavailable`).

**시나리오(PoC `test_idem_store_fill`, `max_keys=3`으로 축소):** `aci:purchase` scope가 있는 사용자가 `max_amount`를 넘는
금액으로 호출합니다. 매 호출이 정적 한도 검사에서 거부되고, 거부 영수증과 함께 **done** 항목으로 24시간 저장됩니다.
CIBA는 정적 한도 검사보다 뒤에 있어서 사용자 승인 없이도 거부 항목을 계속 만들 수 있습니다. 맵이 가득 차면 다른 사용자(alice)의
정상 결제가 **503**을 받습니다. 실제 크기로 계산하면 사용자당 분당 30건 기준 하루 43,200개이므로, 사용자 3명 정도면 24시간 동안
결제 기능 전체가 멈춥니다. 거부 영수증도 같은 수만큼 체인과 sqlite에 쌓입니다.

**수정 제안:** 멱등 항목에 사용자별 상한을 두고(예: 사용자당 1,000개) 전역 맵 대신 사용자 단위로 나눕니다.
거부 응답은 TTL을 짧게 잡습니다(예: 10분). 사용자별 거부 영수증 발급 빈도도 제한합니다. 기본 운영 설정은 Redis 백엔드를 권장합니다.

## 3. MEDIUM — 비-mutating 도구에 step-up/amount scope를 붙이면 L3 통제를 모두 우회 [PoC]

**위치:** `tool_call.py:54-59`(L3 경로는 `tool.mutating`일 때만 탐), `config.py:220-234`(`_check_tools`에 해당 검증 없음),
`pipeline.py:135-137`·`tool_call.py:61-77`(`methods:`로 매핑한 메서드도 scope만 검사함).

**시나리오(PoC `test_nonmutating_stepup_bypass`):** 운영자가 `aci:purchase`(step_up: ciba)와 `amount`가 붙은 도구를
`mutating: false`로 선언합니다(실수, 또는 "조회 + 결제" 성격 도구). 설정 검증을 그대로 통과하고, 호출하면 deposit 99,000,000으로
업스트림이 실행되면서 **CIBA 요청 0건, RAR 검사 없음, Idempotency-Key 불필요, 영수증 없음**이 됩니다.
`methods: {"x/charge": "aci:purchase"}`처럼 step-up scope에 매핑한 MCP 메서드도 마찬가지로 승인 없이 실행됩니다.

**수정 제안:** 설정 검증에서 다음을 거부합니다. `amount`가 있거나 scope의 `step_up`이 설정된 도구는 `mutating: true`여야 하고,
`methods:`에는 step_up scope를 매핑할 수 없게 합니다. 또는 실행 경로를 scope의 `step_up`·`amount` 유무로 정하게 바꿉니다.

## 4. MEDIUM — R6 부분 수정: 중첩 객체가 열려 있음 [PoC]

**위치:** `config.py:167-176`(`_closed_schema`는 최상위 `type: object`에만 `additionalProperties: false`를 넣음).

**시나리오(PoC `test_nested_schema_open`):** 스키마에 `"filter": {"type": "object"}` 같은 중첩 객체가 있으면
`{"filter": {"user_id": "victim", "admin": true}}`가 검증을 통과해 업스트림 `?filter={"user_id":"victim","admin":true}`로
전달됩니다. 1단계 #6의 mass-assignment가 한 단계 아래에서 그대로 남아 있습니다. 최상위에 `type`이 없는 스키마
(`{"properties": ...}`만 있는 경우)도 열린 상태로 남습니다.

**수정 제안:** 스키마를 재귀로 돌면서 `properties`·`items`·`$defs`·`allOf`/`anyOf`/`oneOf` 안의 모든 object 스키마에
`additionalProperties: false`를 기본값으로 넣습니다. 열린 객체가 필요하면 운영자가 명시적으로 `true`를 쓰게 합니다.
최상위 스키마는 `type: object`를 필수로 합니다.

## 5. MEDIUM (설계) — RAR 한도를 토큰 `jti`로 세어서 재발급 시 초기화

**위치:** `rar.py:134`(`key = f"rar:{jti}:{grant.index}"`). 계약서 L3-3의 "usage counted per token `jti`"를 그대로 구현한 것입니다.

**시나리오:** AS가 같은 `authorization_details`(예: `max_uses: 1`, `max_amount: 100000`)로 refresh token을 발급하면,
에이전트는 access token을 다시 받을 때마다 새 `jti`로 한도를 처음부터 쓸 수 있습니다. 사용자가 "1회, 10만 원"으로 위임했어도
토큰 수명(예: 1시간)마다 다시 쓸 수 있게 됩니다. 실제로 악용 가능한지는 AS의 refresh 정책에 달려 있지만,
게이트웨이 혼자서는 상한을 보장하지 못합니다.

**수정 제안:** 사용량 키를 grant의 안정적인 식별자에 묶습니다. 예를 들어 `authorization_details` 항목의 `id`나
AS가 발급한 grant id(`grant_id`/`sid` 클레임)를 쓰고, 없으면 `sub` + 해당 detail의 JCS 해시를 씁니다.
계약서 L3-3도 함께 고쳐야 합니다(lead 결정 사항).

## 6. MEDIUM (open mode 전용) — 전역 디렉터리 fetch 예산을 소진시켜 정상 에이전트를 DoS [PoC]

**위치:** `directory_cache.py:18-19,89,91-104`(전역 token bucket burst 60, 초당 1회), `directory.py:176-190`
(throttle 거부 → `DirectoryUnavailable` → negative cache 30초).

**시나리오(PoC `test_directory_global_starvation`):** `registered_only: false`일 때 인증되지 않은 공격자가
`Signature-Agent: "https://a{i}.attacker.example/d"`처럼 서로 다른 호스트(와일드카드 DNS)로 초당 1건 이상 요청합니다.
per-origin 제한은 호스트마다 따로라서 우회되고, 전역 bucket만 비게 됩니다. 정상 에이전트의 캐시가 만료되면(최대 TTL 3600초,
stale 허용 3600초) 갱신이 "global fetch rate limit"으로 거부되고 30초 negative cache에 들어간 뒤 fail-closed로 401이 됩니다.
결과적으로 모든 에이전트가 차단됩니다. 기본값 `registered_only: true`에서는 허용 목록 URL만 fetch하므로 해당되지 않습니다.

**수정 제안:** 예산을 둘로 나눕니다. **이미 캐시된(과거에 검증 성공한) URL의 갱신**용 예산은 처음 보는 URL용 예산과 분리하거나
갱신을 우선 처리합니다. 처음 보는 URL은 registrable domain(eTLD+1) 단위로 제한합니다. throttle로 거부된 경우는
negative cache에 넣지 말고 stale 사본을 계속 허용합니다.

## 7. LOW — JCS가 큰 정수를 접어서 멱등 fingerprint·`args_sha256`이 충돌 [PoC]

**위치:** `jsonrpc.py:46-49`(`_bounded_int`는 double 범위까지만 막고 2^53 초과 정수는 허용), `receipts.py:60-66`, `idempotency.py:32-33`.
코어 확인: `canonical_json('{"a":9007199254740993}')`의 결과가 `{"a":9007199254740992}`입니다(RFC 8785의 ECMAScript 숫자 규칙대로 동작한 것).

**시나리오(PoC `test_bigint_idem_collision`):** `reservation_id`가 integer인 도구에서 같은 키 `"same"`으로
9007199254740993을 취소한 뒤 9007199254740992를 요청하면 `Idempotent-Replayed: true`로 **993의 취소 응답**이 돌아오고,
992는 실행되지 않습니다. 영수증의 `args_sha256`도 두 인자를 구별하지 못합니다(부인 방지 약화).

**수정 제안:** `strict_loads`에서 |정수| > 2^53−1을 400으로 거부합니다(I-JSON, RFC 7493). 큰 ID는 문자열로 받게 스키마에 명시합니다.

## 8. LOW — 커밋 뒤 `idem_complete` 실패 → 503, 키가 24시간 고착 [PoC]

**위치:** `transaction.py:88`(`idem.complete`가 try 밖에 있음), `state/_lua.py:37-38`(`in_flight`의 TTL이 24시간).

**시나리오(PoC `test_idem_complete_failure`):** 업스트림 결제가 커밋되고 영수증도 발급된 뒤 Redis가 잠깐 장애를 일으키면
클라이언트는 **503**을 받습니다. 같은 키로 재시도하면 **409 in_flight**가 24시간 계속 반환됩니다. 결제는 됐지만 에이전트와
사용자는 결과도 영수증도 받을 수 없습니다. 프로세스가 요청 처리 중에 죽어도 같은 상태가 됩니다.

**수정 제안:** `complete` 실패는 로그와 알람만 남기고 이미 만든 응답을 그대로 반환합니다. `in_flight` TTL은 업스트림 timeout에
CIBA timeout과 여유분을 더한 값(수 분)으로 짧게 잡고, 완료 시점에 24시간으로 늘립니다.

## 9. LOW — CIBA 승인 요청 폭주(push fatigue)

**위치:** `transaction.py:135-153`. mutating 호출마다(정적 한도를 통과한 경우) `request_approval`이 1회 실행됩니다.

악의적이거나 오작동하는 에이전트가 사용자당 분당 최대 30건(`rpm_per_user`)의 승인 push를 사용자 기기로 보낼 수 있습니다.
MFA fatigue와 같은 방식으로, 사용자가 실수로 승인하게 만드는 데 쓰일 수 있습니다. 승인 요청을 따로 제한하거나 중복을 없애는 장치가 없습니다.
**수정 제안:** 사용자당 진행 중인 CIBA 요청을 1건으로 제한하고, 분당 요청 수 상한과 연속 거부 시 쿨다운을 둡니다.

## 10. LOW — CIBA 오류 상세가 클라이언트에 노출

**위치:** `ciba.py:109`(`f"authorization server unreachable: {exc}"`), `ciba.py:124`(AS의 `error` 값), `ciba.py:146`.
httpx 예외 문자열과 AS 내부 오류 코드가 그대로 502 `message`로 에이전트에게 전달됩니다. 1단계 #7의 디렉터리 메시지와 같은 문제입니다.
**수정 제안:** 클라이언트에는 고정 문구(`step_up_unavailable`)만 보내고 상세는 로그로 남깁니다.

## 11. LOW (PLAUSIBLE) — 메모리 백엔드를 여러 워커로 띄우면 한도와 재전송 방어가 무력화

**위치:** `state/memory.py:3-4`(문서에는 "Not shared across processes"라고 적혀 있음), `app.py:124-126`.
`uvicorn --workers N`이나 인스턴스 여러 대에 `state.backend: memory`(기본값)를 쓰면 멱등 키·RAR 사용량·서명 nonce·DPoP jti가
프로세스마다 따로 관리됩니다. 요청이 다른 워커로 가면 같은 키로 중복 실행되고, RAR 한도는 N배가 되며, nonce·jti 재전송도 통과합니다.
시작 시 이를 감지하거나 막는 장치가 없습니다.
**수정 제안:** memory 백엔드일 때 `WEB_CONCURRENCY`나 `--workers`가 1보다 크면 시작을 거부하거나 크게 경고합니다.
운영 프로필에서는 `backend: redis`를 필수로 합니다.

---

## 중점 항목별 확인 결과 (문제 없음 또는 위 발견으로 대체)

- **DPoP** (`dpop.py`, `core/dpop.rs`): `cnf.jkt`가 있는 토큰을 Bearer로 보내면 401입니다(다운그레이드 차단 확인).
  cnf가 없는 토큰을 DPoP 스킴으로 보내도 401입니다. proof는 정확히 1개만 허용(`,` 거부)합니다. `typ=dpop+jwt`, alg 허용 목록,
  header jwk에 개인키 멤버가 있으면 거부, jwk와 alg의 짝 검사를 합니다. `htm`은 정확히 일치해야 하고, `htu`는 query·fragment를 빼고
  scheme·authority를 소문자로 바꾸고 기본 포트를 정규화해서 비교하며, `@`(userinfo)가 있으면 거부합니다. `iat`은 ±`dpop_max_age_s`
  안이어야 하고, `ath`(상수 시간 비교)와 `jkt == cnf.jkt`를 검사합니다. `jti`는 `dpop:{jkt}:{jti}` 키로 2×max_age 동안 재사용을
  막는데, 이 기간이 proof 유효 기간 전체를 덮습니다. `dpop` 헤더가 있으면 HTTP 서명의 필수 covered component가 됩니다.
  서버 nonce(`DPoP-Nonce`)는 지원하지 않는데, 계약 범위 밖입니다. `require_dpop`은 계약대로 mutating 도구에만 적용됩니다.
- **Idempotency-Key**: 키 범위는 `sha256([agent, user, key])`이고 fingerprint는 도구 + `args_sha256`입니다. 그래서 다른 사용자나
  에이전트의 응답을 볼 수 없고, 다른 본문으로 재사용하면 422입니다(예외는 #7). in-flight 중이면 409이고, memory(단일 이벤트 루프)와
  Lua 모두 원자적으로 동작합니다. 실패 후 abort의 문제는 #1, 고착 문제는 #8에 적었습니다. 재반환하는 헤더는 허용 목록 4개로 제한되고
  JSON-RPC id는 현재 요청 값으로 바꿔서 정보 노출이 없습니다. replay 전에도 서명·토큰·scope·DPoP 검사를 다시 거칩니다.
- **RAR**: 금액은 JSON Pointer가 가리키는 값이 bool·문자열·음수·소수면 `-32602`이고, `30000.0`은 정수로 받아들입니다.
  NaN·Infinity는 R1에서 400입니다. `consume`은 memory와 Redis Lua 모두 원자적인 check+increment이고, 같은 키에 대한 동시 요청도
  상한을 넘지 않습니다. 업스트림이 확정적으로 실패하면(4xx tool error) 반환하는 것은 맞는 동작입니다(결과 불명 상태는 #1).
  큰 수는 memory에서는 Python int라서 정확하고, Redis Lua에서는 2^53 근처에서 double로 비교하지만 거부 방향으로만 틀어집니다.
  참고로 도구에 `currency_const`가 없고 currency pointer 값도 없으면 통화 비교를 건너뜁니다(`rar.py`의 `_detail_grant`).
  예시 설정은 `currency_const`를 쓰므로 해당되지 않지만, 설정 검증에서 금액 도구는 통화 출처를 필수로 하는 것을 권장합니다.
- **CIBA**: `binding_message`는 운영자 템플릿과 검증된 스칼라 인자로만 만들고, 제어·서식 문자(RTL override 등)를 제거하고 길이를
  제한합니다. 템플릿 필드는 단순 식별자만 허용해서 속성 접근이나 변환을 막습니다. 승인은 같은 요청 안에서 같은 `arguments`
  객체로 실행되므로 TOCTOU가 없습니다. 거부 시 거부 영수증이 체인에 들어가고, timeout이면 401 `step_up_required`이며, 폴링은
  `slow_down`·`expired_token`을 처리합니다. 다만 템플릿에 없는 인자(예: 결제수단 id)는 사용자에게 보이지 않습니다. 운영 가이드에
  "금전적 의미가 있는 인자는 모두 템플릿에 넣을 것"을 명시하기를 권장합니다.
- **Redis**: 모든 상태 변경은 `KEYS[1]` 하나만 쓰는 Lua 스크립트이거나 `SET NX EX`입니다. 키는 `key_prefix`와 고정 namespace
  (`rl:`, `nonce:sig:`/`nonce:dpop:`, `idem:`, `limit:rar:`)로 구분하고, 사용자 입력은 해시(idem)하거나 구분자 충돌이 없는 형태
  (thumbprint, 정수 index)여서 키 주입이 불가능합니다. `RedisError`는 `StateStoreError`로 바뀌어 503 fail-closed가 됩니다.
- **영수증 체인/저장소**: 단일 writer 스레드에서 `BEGIN IMMEDIATE` 안에서 head를 읽고 insert하며, 서명도 그 안에서 합니다.
  `UNIQUE(prev)`도 있어 다중 프로세스에서도 체인이 갈라지지 않습니다. 참고로 SQLite UNIQUE는 NULL끼리 중복을 허용하므로 genesis
  행(`prev` NULL)은 여러 개 생길 수 있지만, `BEGIN IMMEDIATE` 덕분에 실제로는 생기지 않습니다. 영수증 실패는 `receipt_failed`로
  기록하고 알람 로그를 남기며, 결과에 플래그를 붙여 반환합니다(R1).
- **JCS**: RFC 8785의 숫자 직렬화(`1e+23`, `-0`→`0`)를 따르고, 범위를 벗어나는 숫자는 거부합니다. 큰 정수 문제는 #7에 적었습니다.
- **DoS·노출**: 본문 상한(1 MiB), 업스트림 응답 상한(4 MiB)과 전체 deadline, 디렉터리 64 KiB/3초, LRU 10k와 negative cache가
  있습니다. 노출 문제는 #10을 제외하면 일반 메시지만 반환합니다.

## R1~R11 재검증 표

| ID | 내용 | 결과 | 근거 |
|---|---|---|---|
| R1 | 엄격한 JSON 파싱, 업스트림 호출 전 hash·amount 계산, 영수증 실패 처리 | **닫힘** (보완: #7) | NaN, `1e999`, `\ud800` → 400 [PoC `test_r1`]. `fingerprint`·`_amount`가 업스트림보다 먼저 실행됨. `_success`에서 `receipt_failed` 처리 |
| R2 | 공개 URL 기준 authority 검사, authorization·dpop 서명 필수, nonce 기본값 | **닫힘** | Host 불일치 → 421. 서명이 Authorization을 덮지 않으면 401. nonce 없으면 401. 같은 서명 재전송 → 401 [PoC `test_r2`] |
| R3 | id 없는 비-notification 거부 | **닫힘** | id 없는 `tools/call` → 400이고 업스트림 호출 0건 [PoC] |
| R4 | mcp 메서드 허용 목록과 `methods:` 매핑 | **닫힘** (보완: #3) | `resources/read` → -32601, 업스트림 호출 0건 [PoC]. 매핑된 메서드는 scope 검사와 metering을 거침. step-up scope 매핑은 막지 않음(#3) |
| R5 | stale-if-error ≤3600초, 404/410 시 제거 | **닫힘** | `directory.py:151-174`, `directory_cache.py:CacheEntry.usable_stale` |
| R7 | LRU, throttle, negative cache, 일반 메시지만 노출, DNS pinning | **대부분 닫힘** (open mode 잔여: #6) | LRU 10k, 처음 보는 URL과 갱신이 같은 전역 예산을 씀(#6). pinning: 한 번만 resolve하고 모든 IP 검증, IP 리터럴로 연결하며 Host·SNI는 원래 호스트명 유지, `Connection: close` |
| R6 | `input_schema` 검증, 닫힌 객체 기본값, amount 검증 | **부분** (#4) | 최상위만 닫힘. 중첩 객체는 열려 있음 [PoC] |
| R8 | nonce 저장 전에 agent rate limit, capacity를 설정에서 계산 | **닫힘** | `pipeline.py:106-108` 순서 확인. `_nonce_capacity`(app.py:91-96) |
| R9 | 청구 분류 | **닫힘** | rest: `billable_http_status` 외의 상태는 `upstream_error`. mcp: -32602만 tool_error. 요청에 202가 오면 upstream_error |
| R10 | `BEGIN IMMEDIATE`와 `UNIQUE(prev)` | **닫힘** | `storage.py:_append_receipt_sync`. NULL genesis 참고 사항은 위 "확인 완료" 참조 |
| R11 | 응답 상한, 전체 deadline, SSE 조기 종료 | **닫힘** | `upstream/http.py`: `asyncio.timeout` + byte cap + `SseScanner` |
| (추가) | DPoP 적용 전까지 cnf가 있는 Bearer 토큰 거부 | **닫힘** | DPoP가 구현됐고, cnf 토큰을 Bearer로 보내면 401 [PoC `test_cnf_bearer`] |

## 수정 확인 (재검토)

- **대상**: 아키텍처 문서 'Phase-2 review fixes'의 P1~P11 수정본. 새 파일 `schemas.py`, `ciba_guard.py`, `state/idem_memory.py`, `state/workers.py`를 포함합니다.
- **방식**: 읽기 전용으로 진행했습니다. 코드를 수정하지 않았고, PoC는 리뷰어 scratch 디렉터리에서 라이브 `gateway/src`를 대상으로 실행했습니다.
- **기존 테스트**: gateway 308개와 core 바인딩 29개, 합계 337개가 통과했습니다. lead의 집계와 같습니다.
- **PoC 위치**: `secreview-tmp/p3/test_recheck.py`, `test_p6.py`. 재현된 6개를 모두 통과했습니다.

### P별 확인 표

| P | 결과 | 근거 |
|---|---|---|
| P1 업스트림 실패 분류 | **부분** (N1, N2, N6) | **닫힌 부분**: ReadTimeout, 5xx, 4 MiB 초과, SSE에 응답 없음, 202는 unknown으로 분류됩니다. 이때 RAR을 유지하고 최종 502/504를 저장하므로 같은 키로 재시도해도 replay만 됩니다. 원 PoC(60000+60000)는 더 이상 재현되지 않습니다. 업스트림에 `Idempotency-Key: "<hex>"`(sf-string)를 전달합니다. `follow_redirects=False`라서 리다이렉트 뒤의 ConnectError가 not_sent로 잘못 분류될 여지는 없습니다.<br>**남은 부분**: ① 요청을 보낸 뒤 httpx 계열이 아닌 예외가 나면 `transaction.py:97-99`가 키를 해제합니다. 깊게 중첩된 응답의 RecursionError와 usage DB 실패가 여기에 해당하며, 재실행으로 이어집니다(N1). ② ConnectTimeout과 PoolTimeout은 실제로는 unknown으로 분류됩니다(N2). ③ mcp 모드에서 `result`가 없는 비정상 응답은 RAR을 반환합니다(N6). |
| P2 멱등 키 quota | **부분** (N3) | **Redis**: `IDEM_BEGIN`, `IDEM_COMPLETE`, `IDEM_ABORT`가 각각 하나의 Lua 스크립트이고 사용 키를 모두 KEYS로 선언하므로 원자적입니다. 기존 키는 상태 판정을 먼저 받고, owner ZSET은 만료 점수로 정리됩니다. 클러스터 미지원은 문서에 명시돼 있습니다.<br>**gateway**: 영수증이 붙은 거부 응답은 `denied_ttl_s`(600초)로 저장됩니다(`transaction.py:96`). 사용자별 quota는 429를 반환합니다. 원 PoC(10만 개를 채워 전원 503)는 재현되지 않습니다.<br>**메모리 backend**: 전역 테이블이 가득 차면 가장 무거운 owner의 **완료(done) 항목**을 축출합니다. 여기에는 성공 결제 기록도 포함되므로, 그 키로 재시도하면 재실행됩니다(N3). |
| P3 설정 검증 | **닫힘** | `config.py:226-228`은 amount나 step-up scope가 있는데 `mutating: false`인 도구를 거부합니다. `config.py:238`은 `methods:`가 step-up scope를 매핑하지 못하게 막습니다. 원 PoC 설정은 이제 로드 단계에서 실패합니다. |
| P4 스키마 재귀 닫기 | **닫힘** (참고 1) | `schemas.py:24-42`는 properties, patternProperties, $defs, items, prefixItems, allOf, anyOf, oneOf, not, if/then/else, dependentSchemas, additionalProperties를 재귀로 돕니다. 최상위가 `type: object`가 아니면 설정 오류입니다. 중첩 객체 PoC는 이제 거부됩니다. |
| P5 grant_key | **닫힘** | `rar.py:139-153`이 키를 만듭니다. `grant_id`가 있으면 `[iss, grant_id, detail]`, 없으면 `[iss, sub, client_id/azp/agent, detail]`을 JCS로 정규화한 뒤 sha256을 취합니다. jti는 쓰지 않으므로 refresh로 새 토큰을 받아도 같은 카운터를 씁니다. detail이 키에 들어가므로 서로 다른 RAR 항목은 카운터를 공유하지 않습니다. TTL은 valid_until 또는 30일입니다. 정규화에 실패하면 거부로 끝납니다(fail-closed).<br>참고: AS가 클라이언트가 제안한 detail에 임의 필드를 붙여 승인해 주면 키가 바뀝니다. 다만 그때마다 사용자 동의가 새로 필요하므로 정상 동작으로 봅니다. |
| P6 디렉터리 refresh 분리 | **부분** (N4) | 처음 보는 URL을 대량으로 보내도 이제 refresh는 고갈되지 않습니다. throttle 거부는 negative-cache하지 않고 stale 사본을 반환합니다. 다만 refresh 버킷이 전역 1개(1/s)이고 `max-age=0`이 허용됩니다. 그래서 공격자가 자기 디렉터리를 한 번만 검증시키면 refresh 버킷을 계속 비울 수 있고, 정상 디렉터리는 stale 1시간 뒤 fail-closed됩니다(open mode). |
| P7 큰 정수 | **닫힘** | `jsonrpc.py:46-53`이 |n| > 2^53−1인 정수를 400으로 거부합니다. float는 파싱된 double이 지문 계산과 업스트림 전송에 똑같이 쓰이므로 둘 사이에 불일치가 생기지 않습니다. |
| P8 in-flight TTL, complete 실패 | **닫힘** (참고 2) | in-flight TTL은 `upstream.timeout_s + ciba.timeout_s + 60`입니다(`transaction.py:217-220`). `complete`가 실패해도 경보 로그만 남기고 응답은 그대로 반환합니다(`idempotency.py:93-100`). |
| P9 CIBA anti-fatigue | **닫힘** | pending은 `consume_limit(max_uses=1)` 한 번으로 원자적으로 잡고, `finally`에서 해제합니다(`ciba_guard.py:60-71`). 예외와 asyncio 취소 모두 해제 경로를 탑니다. 확인용 probe는 `max_uses=0`이라 거부 경로에서 아무것도 쓰지 않습니다(memory와 Lua 모두 확인). 분당 한도와 3회 연속 거부 시 600초 쿨다운도 동작합니다. 승인을 받으면 거부 연속 횟수가 초기화되고, timeout은 횟수에 넣지 않습니다. |
| P10 CIBA 오류 노출 | **닫힘** | `ciba.py:28-31`의 `_unavailable`은 상세 내용을 로그에만 남기고, 클라이언트에는 고정 메시지 `step_up_unavailable`만 반환합니다. AS 연결 실패, 거절, 토큰 엔드포인트 오류, secret 누락이 모두 이 경로를 탑니다. |
| P11 memory backend와 다중 worker | **닫힘** (계약 범위) / 잔여 N5 | `python -m aci_gateway --workers N`와 `$WEB_CONCURRENCY`는 기동을 거부합니다. 다만 `uvicorn --workers`와 `gunicorn -w`는 감지하지 못합니다(N5). |
| R6 / R7 잔여 | R6 **닫힘** (P4), R7 **부분** (N4) | |

### 신규 발견

#### N1. [MEDIUM] 요청 전송 후 예상 밖 예외가 나면 멱등 키가 해제되어 같은 키로 재실행됨 (P1 우회, R1 일부 재발)

- **위치**: `transaction.py:97-99`, `transaction.py:115-117`, `transaction.py:208`, `transaction.py:212`, `upstream/rest.py:283-286`, `upstream/mcp.py:167-170`, `upstream/mcp.py:223-226`
- **원인**: `_transact`는 `AciError`와 `RpcError`만 분류합니다. 그 밖의 예외는 `run()`의 `except BaseException` 분기로 가서 "실행되지 않음"으로 처리되고 `idem.abort`가 호출됩니다. 이때 RAR 소비분은 반환하지 않으므로 한도도 함께 샙니다. 업스트림이 이미 커밋한 뒤에도 이 경로를 탈 수 있는 경우가 둘 있습니다.
  1. **usage DB 실패**: 업스트림 성공 후 `_success`의 `self._exec.record(...)`(212행)가 sqlite 오류를 던지는 경우입니다. 디스크 부족이나 I/O 오류가 원인이 될 수 있습니다. 영수증 발급이 실패해 `receipt_failed`를 기록하려 할 때(208행)도 같습니다. 영수증과 usage는 같은 DB에 있으므로 영수증 실패와 기록 실패는 함께 일어나기 쉽습니다. 이 경우 R1이 막으려 했던 "완료된 결제가 500으로 보임 → 재시도 → 재실행"이 다시 열립니다.
  2. **업스트림의 비정상 응답**: 깊게 중첩된 JSON(약 1000단 이상)을 받으면 `json.loads`가 `RecursionError`를 던집니다. 파서들은 `ValueError`만 잡으므로 이 예외가 그대로 빠져나옵니다. 계약상 "malformed response"는 unknown이어야 합니다.
- **PoC**:
  - `test_n1b_metering_failure_reexecutes`: `insert_usage`가 `OperationalError`를 던지게 했습니다. 첫 호출은 500이고, 같은 키로 재시도하자 200이 돌아왔으며 `committed == [1000, 1000]`입니다.
  - `test_n1_deep_json_reexecutes`: 201 응답 본문을 `[`×100000으로 했습니다. 첫 호출에서 RecursionError(500)가 났고, 같은 키로 재시도하자 200, `committed == [1000, 1000]`입니다. 금액을 60000으로 하면 재시도가 403 `limit_exceeded`로 막히는데, 첫 시도의 RAR 소비분이 반환되지 않았기 때문입니다.
- **수정안**:
  - `exec.run`에 들어간 뒤(요청을 보냈을 수 있는 시점부터) 발생하는 예외는 모두 unknown으로 다룹니다. `outcome_unknown` 응답을 최종으로 저장하고, abort와 release는 하지 않으며, 경보 로그를 남깁니다.
  - `_success`의 metering 호출은 try/except로 감싸고 실패 시 경보 로그만 남깁니다.
  - 파서들은 `RecursionError`도 잡아 `upstream_unknown`으로 변환합니다.

#### N2. [LOW] ConnectTimeout과 PoolTimeout이 실제로는 unknown으로 분류됨 (P1 계약 불일치, fail-safe 방향)

- **위치**: `upstream/http.py:82-88`
- **원인**: 바깥의 `asyncio.timeout(deadline_s)`이 pool 대기와 connect보다 먼저 시작하고, 시간 길이는 httpx의 pool·connect timeout과 같습니다. 그래서 항상 바깥 타이머가 먼저 만료되어 `TimeoutError`가 나고, 이것이 unknown으로 분류됩니다. 결과적으로 `NOT_SENT_ERRORS`에 넣은 `ConnectTimeout`과 `PoolTimeout`은 사실상 쓰이지 않는 코드입니다.
- **영향**: 이중 결제는 일어나지 않습니다. 대신 다음 문제가 생깁니다.
  - 업스트림이 SYN을 버리는 장애가 나거나 커넥션 풀이 고갈되면, 아무것도 보내지 않았는데도 RAR 소비분이 유지됩니다(TTL 최대 30일). 해당 키도 24시간 동안 504로 고정됩니다.
  - 에이전트가 새 키로 재시도할 때마다 한도가 줄어듭니다.
  - httpx 클라이언트 하나를 업스트림, 디렉터리 조회, CIBA가 함께 씁니다(`app.py:122`, 기본 연결 100개). 그래서 open mode에서 느린 디렉터리 조회가 풀을 점유하면 풀 고갈이 더 쉬워집니다.
- **PoC**:
  - `test_n2_pool_timeout_is_unknown`: `max_connections=1`인 실제 소켓으로 풀 대기를 만들었고, 결과는 `UpstreamOutcomeUnknown "upstream timed out"`입니다.
  - `test_n2_connect_timeout_is_unknown`: httpcore처럼 connect timeout 뒤에 `ConnectTimeout`을 던지는 transport로 확인했고, 결과는 unknown입니다.
- **수정안**:
  - httpx의 connect·pool timeout을 전체 deadline보다 짧게 둡니다(예: `httpx.Timeout(deadline, connect=min(5, deadline/2), pool=min(5, deadline/2))`).
  - 또는 `TimeoutError` 발생 시 요청 바이트가 이미 쓰였는지를 기준으로 판정합니다(httpx `trace` extension의 `http11.send_request_headers.started` 활용).

#### N3. [MEDIUM] 메모리 backend에서 테이블이 가득 차면 성공한 결제의 멱등 기록이 축출되어 같은 키로 재실행됨 (P2 회귀)

- **위치**: `state/idem_memory.py:189-203`
- **원인**: `_has_room`은 전역 테이블이 가득 차면 가장 무거운 owner의 가장 오래된 `done` 항목을 지웁니다. `done`에는 거부 응답뿐 아니라 **성공 결제의 최종 응답**도 들어 있습니다. 이 항목이 지워지면 피해 사용자가 같은 키로 재시도할 때 `new`가 반환되어 결제가 다시 실행됩니다.
- **악용 조건**: 메모리 backend(기본값)에서 전역 10만 개가 채워져야 하므로, 사용자당 1000개 기준으로 약 100명 이상이 필요합니다. 공격자는 sybil 계정 100개로 채울 수 있습니다. 24시간 TTL인 billable 4xx tool error 응답으로 채우는 것이 가장 쉽습니다. 계정을 하나 더 쓰면 fair share 미만으로 축출을 유발할 수 있습니다. 공격이 없어도 활성 사용자가 많은 단일 worker 배포에서는 자연스럽게 발생합니다.
- **부수 문제**: 테이블이 가득 찬 동안에는 매 `begin`이 10만 항목 전체를 `_purge`하고 owner 전체를 `max`로 훑습니다(O(n)). 이 때문에 요청마다 지연이 생깁니다.
- **PoC**: `test_n3_eviction_drops_done_success`(용량 4, victim은 성공 2건, sybil-1은 2건). sybil-2가 begin하면 victim의 `v1`이 축출되고, 이후 `v1`의 begin 결과는 `new`(재실행)입니다.
- **수정안**:
  - 성공(2xx 결과) 항목은 절대 축출하지 않습니다. 축출 대상은 짧은 TTL의 거부 항목으로 한정하거나 아예 축출하지 않고, 대신 새 요청에 `quota`(429)를 반환합니다. 즉 fail-closed로 바꿉니다.
  - 만료 항목은 TTL 순 힙이나 OrderedDict로 점진적으로 정리합니다.

#### N4. [MEDIUM, open mode만 해당] 한 번 검증된 공격자 디렉터리가 전역 refresh 버킷을 고갈시켜 정상 디렉터리가 fail-closed됨 (P6/R7 잔여)

- **위치**: `directory_cache.py:20-23`, `directory_cache.py:136-145`, `directory.py:84-90`, `directory.py:186-188`
- **원인**: refresh 예산(버스트 60, 1/s, 동시 16)이 전역 하나이고, `"*"` 키를 씁니다. "known" 자격은 JWKS가 한 번 유효했던 URL이면 누구에게나 주어집니다. 서명 검증 성공은 요구하지 않습니다. 또 `parse_max_age`가 `max-age=0`을 허용하므로 공격자의 엔트리는 즉시 만료됩니다. 그 결과 공격자 요청 하나마다 refresh 토큰이 하나씩 소비됩니다.
- **영향**: 공격자가 초당 1건 정도만 계속 보내면 정상 에이전트의 refresh가 계속 거부됩니다. 정상 디렉터리는 만료 후 `STALE_IF_ERROR_S`(1시간) 동안 stale 사본으로 버티다가 fail-closed(401)됩니다. 덧붙여 공격자가 known URL을 1만 개 만들면(신규 예산 1/s 기준 약 3시간) LRU `_known`에서 정상 URL이 밀려나 원래의 R7 상태로 돌아갑니다.
- **PoC**: `test_p6.py::test_p6_known_attacker_url_starves_refresh`. 공격자가 초당 1건을 보내는 동안 정상 디렉터리 fetch는 0회였고, 만료 후 3600초에 `DirectoryUnavailable`이 났습니다.
- **수정안**:
  - refresh 예산을 origin별로 나눕니다(origin당 버킷과 동시성 1).
  - 최소 TTL 하한을 둡니다(예: `max(max-age, 60)`).
  - 서명 검증에 성공한 디렉터리만 known으로 승격합니다.
  - 필요하면 registered 디렉터리의 refresh를 별도 우선 처리합니다.

#### N5. [LOW, PLAUSIBLE] P11 검사가 `uvicorn --workers`와 `gunicorn -w`를 감지하지 못함

- **위치**: `state/workers.py:15-25`, `app.py:132`
- **원인**: 앱 팩토리의 검사는 `$WEB_CONCURRENCY`만 봅니다. `uvicorn aci_gateway...:app_factory --factory --workers 4`나 `gunicorn -w 4 -k uvicorn.workers.UvicornWorker`는 이 환경변수를 설정하지 않으므로 검사를 그대로 통과합니다. 그러면 원래 #11 문제(한도, 재전송 방어, 멱등성이 worker별로 분리됨)가 다시 생깁니다. 계약 범위(`python -m aci_gateway`)는 충족하므로 배포 방식에 따른 잔여 위험입니다.
- **수정안**: 메모리 backend가 기동할 때 배타 파일 잠금을 잡게 합니다(예: `fcntl.flock`으로 `<db 경로>.memory.lock`). 두 번째 프로세스가 잠금을 얻지 못하면 기동을 거부합니다. 운영 문서에도 이 제약을 적습니다.

#### N6. [LOW, 코드 경로 확인] mcp 모드에서 `result`도 `error`도 없는 비정상 응답이 RAR을 반환함

- **위치**: `executor.py:425-429`, `transaction.py:118-121`, `upstream/mcp.py:223-229`
- **원인**: JSON 응답일 때는 id 일치 여부와 `result`/`error` 존재를 검사하지 않습니다. 그래서 `{}`나 `{"result":"x"}` 같은 응답이 `ExecResult(None)`이 되고, "업스트림이 거절함"으로 처리되어 `rar.release`가 호출됩니다. 응답이 최종으로 저장되므로 재실행은 없습니다. 다만 업스트림이 실제로 커밋했다면 한도가 적게 집계됩니다. 계약상 이런 응답은 unknown이어야 합니다.
- **수정안**: `_decode`의 JSON 경로에서도 `id == msg_id`이고 `result` 또는 `error`가 있는지 검사하고, 아니면 `upstream_unknown`으로 처리합니다. 또 `error` 객체가 있을 때만 release합니다.

### 참고 (취약점 아님)

1. **P4 기능 회귀**: `allOf`로 두 객체 스키마를 조합하면 각 가지가 따로 닫힙니다. 그래서 `{"p":{"a":1,"b":2}}`처럼 정상적인 입력도 거부됩니다(확인함). fail-closed 방향이므로 보안 문제는 아니지만, 운영자가 스키마를 작성할 때 주의해야 합니다. 조합 스키마에는 `unevaluatedProperties: false`를 쓰도록 안내하는 것을 권장합니다. 또 `{"maxProperties":5}`처럼 type도 properties도 없는 스키마는 열린 채로 남습니다(작성자의 선택).
2. **P8**: CIBA `slow_down`이 올 때마다 poll 간격이 +5초씩 상한 없이 늘어납니다. 마지막 sleep이 길어지면 실제 소요 시간이 in-flight TTL의 여유분(60초)을 넘을 수 있습니다. 그러려면 AS가 비정상적으로 동작해야 하므로 위험은 낮습니다. 간격에 상한을 두거나 남은 deadline으로 sleep을 잘라 주면 됩니다.

### 요약

- **P 결과**: 닫힘 8건(P3, P4, P5, P7, P8, P9, P10, P11 계약 범위), 부분 3건(P1, P2, P6), 미해결 0건입니다.
- **신규 발견**: CRITICAL 0 / HIGH 0 / MEDIUM 3(N1, N3, N4) / LOW 3(N2, N5, N6)입니다.
- **우선 처리 권장**: N1입니다. 저장소 장애처럼 자연스럽게 생기는 상황에서도 같은 키로 재실행되기 때문입니다. 다음은 메모리 backend를 기본으로 쓴다면 N3입니다.
