[English](README.md) | **한국어**

# AgentGW 게이트웨이 (`agentgw`)

AgentGW의 핵심이자 ACI(Agent Connect Interface) 구현체입니다. 기존 서비스 앞에 두는 FastAPI 게이트웨이입니다. AI 에이전트가 MCP로 들어올 때 표준화된 AAA(인증·권한·과금)를 적용합니다.
- 에이전트 신원: RFC 9421 서명, Web Bot Auth
- 사용자 토큰: RFC 9068 JWT와 `aci:*` 스코프
- 호출량 제한, 사용량 집계, 서명된 영수증

인터페이스 계약은 `docs/design/gateway-architecture.md`에 있습니다.
암호 연산과 자주 쓰는 상태 처리는 Rust 확장 `agentgw_core`(`core/agentgw-core-py`)가 맡습니다.

## 실행

```bash
# 저장소 루트에서 실행. agentgw_core가 .venv에 미리 빌드되어 있어야 함 (core/ 참고)
uv pip install --python .venv/bin/python -e gateway
.venv/bin/python -m agentgw --config path/to/gateway.yaml --host 127.0.0.1 --port 8000
# 또는: AGENTGW_CONFIG=path/to/gateway.yaml .venv/bin/python -m agentgw

# 테스트 (네트워크 불필요)
.venv/bin/pytest gateway/tests --cov=agentgw

# 종단 데모: 가짜 upstream :9000, 에이전트 키 디렉터리 :9100, 가짜 CIBA AS :9200, 게이트웨이 :8000
bash examples/restaurant/run_demo.sh
```

## 엔드포인트

| 경로 | 용도 |
|---|---|
| `POST /mcp` | MCP JSON-RPC (authority → 서명 → 에이전트 호출량 제한 → nonce → 토큰 → DPoP → 사용자 호출량 제한 → 스키마 → 스코프 → [L3] → upstream → 사용량 집계 → 영수증) |
| `GET /.well-known/aci.json` | ACI 매니페스트 (`aci_version` 0.2, 스코프, 가격, 한도, `receipts`) |
| `GET /.well-known/oauth-protected-resource[/mcp]` | RFC 9728 리소스 메타데이터 |
| `GET /.well-known/aci-receipt-keys.json` | 영수증 검증용 공개 JWKS |
| `GET /healthz` | 살아 있는지 확인 |

## 설정 (`gateway.yaml`)

스키마와 기본값은 `src/agentgw/config.py`, 전체 예시는 `examples/restaurant/gateway.yaml`에 있습니다.
상대 경로는 YAML 파일이 있는 폴더를 기준으로 해석합니다.

- `public_base_url` + `mcp_path` = OAuth 리소스(토큰 `aud`).
- `public_base_url`이 기대하는 `@authority`도 정합니다. 다른 `Host` 값은 421을 받습니다.
- `upstream`: 두 가지 중 하나입니다.
  - `{type: rest, base_url}`: 게이트웨이가 MCP 서버 역할을 하고, 도구를 `tools.*.rest`로 REST에 연결합니다.
  - `{type: mcp, url}`: 기존 MCP 서버로 전달합니다(JSON 또는 SSE 응답).
  - 둘 다 `timeout_s`(전체 제한 시간)와 `max_response_bytes`(4 MiB)를 받습니다.
- `authorization`:
  - `issuer`, `jwks_file` **또는** `jwks_uri`, `algs`, `scopes`(risk/consent/step_up), `leeway_s`(30)
  - `require_dpop`(false면 mutating 도구에만 `cnf.jkt` 토큰 필요), `dpop_max_age_s`(60)
  - `ciba: {endpoint, token_endpoint, client_id, client_auth: none|client_secret_basic, client_secret_env, poll_interval_s, timeout_s, max_per_minute (5)}`: 어떤 스코프에 `step_up: ciba`가 있으면 필수입니다.
  - `rar_usage_ttl_s`(30일): 권한 부여에 `valid_until`이 없을 때 RAR 사용량 카운터가 유지되는 기간입니다.
- `agents`: `registered_only`, `allowed_directories`(키 디렉터리 URL 목록).
- `directory`: `require_signed_response`(**true**), `max_signature_validity_s`(86400, 최대 7일).
  - `Signature-Agent` 디렉터리의 키는 디렉터리 **응답**에 그 키로 만든 올바른 HTTP 메시지 서명이 있을 때만 신뢰합니다(draft-meunier-http-message-signatures-directory).
  - 서명 조건:
    - 키마다 `Signature-Input`/`Signature` 항목이 하나씩 있어야 합니다.
    - 서명 대상은 정확히 `("@authority";req)`(디렉터리 URL의 authority)여야 합니다.
    - `tag="http-message-signatures-directory"`, `keyid`는 RFC 7638 thumbprint입니다.
    - `created`가 있어야 하고, `expires`는 필수입니다.
  - 서명이 없는 키는 버립니다. 검증된 키가 하나도 없는 디렉터리는 사용 불가로 보고, 401 `aci_signature_invalid`를 내며 `unsigned_directory`로 기록합니다.
  - 캐시 TTL은 가장 이른 서명 `expires`를 넘지 않습니다.
  - `false`로 두면 서명 없는 디렉터리도 계속 동작합니다(URL마다 WARNING 한 번). 이전 단계에서 넘어올 때만 쓰세요.
  - 디렉터리 운영자는 `agentgw_core.sign_directory_response(authority, private_jwks_json, created, expires)`로 서명합니다. 예시는 `examples/restaurant/agent_directory.py`(요청마다 다시 서명, 1시간 유효)를 보세요.
- `signature`: `max_age_s`(60), `require_nonce`(**true**). `authorization`(과 `dpop`)이 있으면 서명 대상에 반드시 포함되어야 합니다.
- `limits`: `rpm_per_agent`, `rpm_per_user`, `max_body_bytes`(1 MiB).
- `metering`: `db_path`(sqlite), 스코프별 `price_krw`, `billable_http_status`(400/404/409/422).
  - 과금 대상: `ok`, `tool_error`(위 REST 상태 코드, MCP `-32602`)
  - 가격 0: `upstream_error`, `upstream_unknown`, `denied`, `receipt_failed`
- `receipts`: `signing_key_file`(Ed25519 개인 JWK), `retention_days`(1825).
- `idempotency`: `ttl_s`(86400), `denied_ttl_s`(600, 거부 응답), `max_keys_per_user`(1000 → 429).
- `state`: `{backend: memory}` 또는 `{backend: redis, redis_url}`.
- `methods`(mcp 모드): 추가 MCP 메서드와 스코프의 대응. 예: `{"resources/read": "aci:read"}`.
  `initialize`/`ping`/`tools/list`/`tools/call`/`notifications/*` 외의 메서드는 `-32601`입니다.
- `tools.<name>`:
  - `scope`, `description`, `title`
  - `input_schema`: draft 2020-12, 실제로 검사함, 최상위는 `type: object`.
    - 중첩된 모든 객체에는 직접 정하지 않는 한 `additionalProperties: false`가 붙습니다.
    - 객체 스키마를 `allOf`/`anyOf`/`oneOf`/`if`로 조합하려면, 조합하는 스키마에 `unevaluatedProperties: false`를 두세요. 그러면 각 분기의 최상위는 열려 있고 중첩 객체는 여전히 닫힙니다.
    - 그렇게 하지 않으면 각 분기가 닫혀서 다른 분기의 필드를 거부합니다.
  - `mutating`: L3와 영수증 적용. 도구에 `amount`나 `step_up` 스코프가 있으면 필수입니다. `methods`에는 step-up 스코프를 연결할 수 없습니다.
  - `amount`: `value`(인자 안의 JSON Pointer)와 `currency_const`/`currency`.
  - `action`: RAR action.
  - `approval_message`: CIBA binding_message 템플릿. 일반 `{arg}` / `{arg:,}` 필드와 `{service}`/`{tool}`을 씁니다.
  - `result`: 영수증 `result`에 넣을 upstream 결과 안의 JSON Pointer.
  - `rest: {method, path}`: `{param}` 템플릿 사용 가능.
  - 목록에 없는 도구는 거부됩니다.

## L3 (mutating 도구)

처리 순서: DPoP(토큰이 묶여 있거나 `require_dpop`일 때) → `Idempotency-Key` → RAR 정적 검사 → CIBA step-up → RAR 원자적 차감 → upstream → 영수증(`idempotency_key`, `approval` 포함).

- **`Idempotency-Key`는 필수입니다.**
  - 이미 끝난 요청이면 `Idempotent-Replayed: true`와 함께 처음 응답을 다시 줍니다.
  - 같은 키에 다른 요청이면 422, 처리 중이면 409입니다.
- **한도·step-up 거부**: 403과 함께, 본문에 서명된 `result: "denied"` 영수증이 담깁니다. 이 거부는 `denied_ttl_s` 동안 저장됩니다.
- **upstream에 보내기 전 실패**(연결 거부, step-up 시간 초과): 키와 차감한 한도를 되돌립니다. 그래서 에이전트는 같은 키로 다시 시도할 수 있습니다.
- **upstream에 보낸 뒤 실패**: 차감한 한도는 유지됩니다. 해당하는 경우:
  - 읽기 시간 초과, 연결 끊김, 5xx
  - 형식이 잘못되었거나 너무 큰 응답
  - id가 맞지 않거나 `result`와 `error` 중 정확히 하나가 아닌 MCP 응답
  - upstream 호출이 시작된 뒤의 모든 예상치 못한 예외
- **upstream 호출부터는 분리·보호된 작업으로 실행됩니다**(종료 시 마저 처리).
  - 클라이언트 연결이 끊겨도 키는 취소되지 않고, 결과는 그대로 저장되어 재시도 때 다시 돌려줍니다.
  - 보낸 뒤 실패는 최종 502/504 `aci_upstream_outcome_unknown`으로 저장됩니다(경보 로그, 사용량 `upstream_unknown`). 그래서 재시도해도 다시 실행되지 않습니다.
- **upstream 쪽 중복 제거**: upstream은 `Idempotency-Key: "<hex sha256(agent,user,key)>"`를 받아 자기 쪽에서 중복을 걸러 낼 수 있습니다.
- **RAR 사용량**: 토큰이 아니라 권한 부여 단위(`grant_id` 클레임, 없으면 issuer+subject+client+detail)로 셉니다. 그래서 토큰을 새로 받아도 한도가 초기화되지 않습니다.
- **CIBA**
  - 사용자당 대기 중인 요청은 하나뿐이고, 분당 `max_per_minute`회까지 보냅니다.
  - 3번 연속 거부되면 10분간 쉽니다.
  - AS 오류는 고정 메시지 `step_up_unavailable`로 돌려줍니다.
- **`dev`**: `allow_insecure_http`, `allow_private_ips`. 로컬 데모 전용이며 운영 환경에서는 절대 쓰지 마세요.

## 상태 저장소와 워커

`state: {backend: memory | redis, redis_url, key_prefix: "aci:"}`는 호출량 제한, 서명 nonce, DPoP `jti`, Idempotency-Key 항목, RAR 사용량, CIBA 보호 상태를 담습니다.

- **memory**(기본값): 프로세스마다 따로 가지므로 워커 하나에서만 씁니다.
  - 시작할 때 `<metering.db_path>.memory.lock`에 배타적 `fcntl.flock`을 겁니다.
  - 두 번째 프로세스는 오류를 내며 시작하지 않습니다. 예: `uvicorn --workers N`, `gunicorn -w N`, 같은 데이터 폴더를 쓰는 두 번째 인스턴스.
  - `python -m agentgw --workers N`이나 `$WEB_CONCURRENCY > 1`은 처음부터 거부합니다.
  - `dev.allow_memory_multiworker: true`는 테스트에서만 쓰세요. 이때 워커들은 한도, 멱등성, 재전송 방지를 서로 공유하지 않습니다.
  - 멱등성 테이블이 가득 차면 거부(4xx) 항목만 지웁니다. 성공 항목과 결과를 알 수 없는 항목은 지우지 않으므로, 새 키는 429를 받습니다.
- **redis**(워커나 인스턴스가 여럿이면 필수): Lua 스크립트로 원자적으로 처리합니다.
  - 단일 primary 또는 Sentinel을 지원합니다.
  - Redis Cluster는 지원하지 않습니다. 멱등성 스크립트가 키 두 개를 다루기 때문입니다.
  - Redis 오류가 나면 안전하게 막고 503을 돌려줍니다.
- 플러그인(`plugins:`)과 `observability.metrics_bind`는 리스너를 하나 더 열기 때문에 역시 워커 하나만 허용합니다(`--workers N` / `$WEB_CONCURRENCY > 1` 거부).

## 관측

`agentgw.observability`는 항상 켜져 있고 부담이 적습니다. 관리 플러그인은 이것을 읽기만 합니다.

- **지표**(Prometheus 텍스트):
  - `agentgw_requests_total{tool,result,code}`, `agentgw_request_duration_seconds`
  - `agentgw_upstream_requests_total{outcome}`, `agentgw_upstream_duration_seconds`
  - `agentgw_denials_total{reason}`, `agentgw_ciba_total`, `agentgw_directory_fetch_total`, `agentgw_alarms_total{kind}`
  - `agentgw_idempotency_total`, `agentgw_state_errors_total`, `agentgw_receipts_total`
  - `agentgw_build_info`, `agentgw_config_version_info`
  - 레이블 값의 종류는 제한되어 있습니다. 도구 이름은 설정에서 오고, 모르는 값은 `other`가 됩니다.
- **이벤트**: 최근 5000개를 링 버퍼에 담습니다(`observability.event_buffer`).
  - `alarm`과 `config_change` 이벤트는 sqlite 테이블 `admin_events`에도 저장해 90일간 보관합니다(`event_retention_days`).
  - 사용자는 `user_hash`로만 나타납니다. `HMAC-SHA256(install_salt, sub)`의 앞 32자리 16진수입니다. `install_salt`는 사용량 DB(`meta` 테이블)에 한 번 만들어지는 32바이트 난수입니다.
  - 영수증 화면도 subject를 이 해시로만 보여 줍니다. 원본 JWS는 요청할 때만 돌려주고, 관리 API는 editor에게만 줍니다.
- **시계열**: 1분 단위로 7일치를 보관합니다. 요청, 오류, 거부, p50/p95/p99, upstream 오류가 들어 있습니다.
- **연결**: 코드 곳곳에서 `observability.hooks`의 도우미 함수로 보고합니다.
  - `AciError.to_response` 안의 `observe_error`
  - `alarm(kind, ...)`: `ALARM <kind> ...` 로그도 남김
  - `track_upstream`, `observe_ciba`, `observe_directory`, `observe_idempotency`, `observe_receipt`
- **core 전용 `/metrics`**: `observability: {metrics_bind: "127.0.0.1:9102"}`로 켭니다. 기본은 꺼져 있습니다.
  이 리스너는 `GET /metrics`만 제공하고 인증이 없습니다. 그러니 loopback이나 내부망에만 두세요.
- **외부 도구 연동**: Prometheus 수집 설정, 경보 규칙, Grafana 패널, Kibana로 이벤트·사용 기록 보내기는 [모니터링 가이드](../docs/monitoring.ko.md)에 있습니다.

## 플러그인 (4단계): core는 혼자서도 동작

core에는 관리 경로도, 화면 파일도, 추가 의존성도 없습니다. 플러그인은 별도의 파이썬 배포판으로, entry-point 그룹 `agentgw.plugins`로 자신을 알립니다. 플러그인은 `plugins:`에 이름이 적혀 있을 **때만** 불러옵니다.

- 이름은 적혀 있는데 설치되지 않았으면, 설치 안내와 함께 시작에 실패합니다.
- 설치되어 있어도 이름이 적혀 있지 않으면 무시합니다.
- `plugins:` 블록이 없으면 core는 entry point를 읽지도 않습니다.

```yaml
plugins:
  admin:                                  # pip install agentgw-admin  (또는 agentgw[admin])
    bind: "127.0.0.1:9101"                # 별도 리스너. MCP 리스너에는 절대 붙지 않음
    tokens:                               # bearer 토큰: SHA-256 16진수 해시만 저장
      - { name: "platform", role: editor, sha256: "<hex>" }   # python -m agentgw_admin token ...
    # tls: { cert: "admin.crt", key: "admin.key" }  # loopback이 아닌 주소에 열 때 필수
config_history: { dir: "var/config-history", keep: 50 }       # core: 버전 + 감사 기록
```

- **플러그인 API** (`agentgw.plugin`, `PLUGIN_API_VERSION = 1`):
  - 플러그인에는 `name`과 `requires_api`가 있으며, `requires_api`가 1이 아니면 거부합니다.
  - `config_model()`(자신의 `plugins.<name>` 블록 검증), `start(ctx, cfg)`, `stop()`을 제공합니다.
  - `PluginContext`는 주로 읽기용이며 키, 비밀값, 원본 StateStore에는 접근할 수 없습니다.
    제공하는 것: `config()`, `redacted_config()`, `config_manager`, `metrics`, `events`, `queries`, `build_info`, `add_listener(app, bind, tls)`.
  - `add_listener`는 같은 이벤트 루프에서 uvicorn Server를 하나 더 띄웁니다. loopback이 아닌 주소에 열려면 `tls`가 필요합니다(`dev.allow_insecure_admin: true`면 예외).
  - 플러그인이 리스너를 하나 더 열기 때문에, `plugins:`가 있으면 멀티 워커 실행을 거부합니다.
- **ConfigManager** (`agentgw.config_manager`):
  - 검증, 차이 비교, 원자적 쓰기, 실행 중 교체, 이력, 해시 체인 감사 기록을 맡습니다.
  - **편집 가능한 항목:**
    - `service`, `tools`, `scopes`(= `authorization.scopes`), `methods`
    - `authorization.{require_dpop, rar_usage_ttl_s, ciba.{max_per_minute, poll_interval_s, timeout_s}}`
    - `idempotency`, `limits`, `directory`, `metering.billable_http_status`, `agents.allowed_directories`
  - **재시작해야 바뀌는 항목:** 그 밖의 전부.
  - **적용 순서:**
    1. 편집한 항목을 원본 YAML에 합칩니다.
    2. P3/P4 규칙을 포함한 전체 검증을 합니다. 디렉터리 URL은 `dev.allow_private_ips`가 아니면 https여야 합니다.
    3. 새 파생 객체를 만듭니다: 도구 표, 닫힌 스키마, 호출량 제한기, 매니페스트, 디렉터리 설정.
    4. YAML을 원자적으로 쓰고(임시 파일, fsync, 이름 바꾸기) `config_history.dir`에 사본을 남깁니다.
    5. 스냅숏을 교체합니다. 처리 중인 요청은 시작할 때의 스냅숏을 그대로 씁니다.
    6. 감사 행을 쓰고(`audit.db`, 각 행이 이전 행을 해시함) `config_change` 이벤트를 냅니다.
  - 교체 전에 실패하면 실행 중인 설정은 그대로입니다.
  - 변경은 잠금과 `If-Match` 버전 확인으로 한 번에 하나씩 처리합니다.
  - 처음 쓸 때 YAML 주석은 사라집니다.
  - 파일에서 불러오지 않은 설정(테스트)은 읽기 전용입니다.

### 보안 리뷰 반영 사항 (docs/reviews/admin-console-security-review.md)

- **A1** `tools.*.rest.path` 규칙:
  - 절대 경로여야 합니다.
  - 다음은 금지합니다: `//`, `@`, `\`, `?`, `#`, 제어 문자, 공백, `.`/`..`, 인코딩된 구분자.
  - `{param}`은 한 경로 조각 전체로만 쓸 수 있습니다.
  - 이 규칙은 불러올 때와 적용할 때 *모두* 검사합니다.
  - 요청 시점에는 해석된 `base_url`의 경로만 늘려서 URL을 만들고, scheme/host/port를 다시 확인합니다. 다르면 아무것도 보내지 않고 `aci_upstream_error`를 냅니다.
  - 경로 인자는 한 조각으로 인코딩합니다(`/` → `%2F`).
- **A3** 감사 행 서명:
  - 감사 행마다 행 해시에 대한 Ed25519 JWS(`typ aci-config-audit+jws`, kid = 영수증 키 thumbprint)가 붙습니다.
  - 최신 `{id, hash}`는 세 곳에 남습니다: `audit-head.json`, 모든 `config_change` 이벤트, `agentgw_config_audit_head` 게이지.
  - `verify`는 `{ok, checked, first_bad, head, legacy_unsigned, warnings}`를 돌려줍니다.
  - 서명 도입 전의 행들이 앞쪽에 이어져 있으면 받아들입니다(체인은 확인하고 경고만 냄). 서명된 행 뒤에 서명 없는 행이 오면 실패입니다.
  - 예전 행을 다시 서명하지는 않습니다.
- **A4** 보안 수준을 낮추는 변경(`security_warnings`)은 `confirm_security_downgrade: true`가 있어야 합니다. 없으면 409 `agentgw_config_confirm_required`입니다. 확인한 목록은 감사 행(`security_ack`)에 저장됩니다.
- **A5** 스냅숏마다 CIBA 클라이언트를 따로 둡니다. 처리 중인 트랜잭션은 이전 것을 계속 씁니다.
- **A7** 민감정보 가리기는 URL 사용자 정보와 token/key/secret/password/sig/auth 쿼리 값까지 지웁니다.
- **A9**
  - `service.operator`는 재시작해야 바뀝니다.
  - `approval_message` 필드는 입력 속성이거나 `service` / `tool`이어야 합니다.
  - `approval_message`를 바꾸는 것은 보안 경고 대상입니다.

## 남은 일

- CIBA ping/push 모드(지금은 poll만 지원)와 `private_key_jwt` 클라이언트 인증.
- DPoP 서버 nonce(`use_dpop_nonce`)는 발급하지 않습니다.
- 영수증 체인은 sqlite 파일마다 따로입니다. 인스턴스가 여럿이면 공유 영수증 저장소가 필요합니다.
- `GET /mcp` SSE 스트림(서버 → 클라이언트 메시지)은 405를 돌려줍니다.
- `args_sha256`은 2단계부터 정확한 JCS(RFC 8785)를 씁니다. 1단계 영수증 중 실수나 큰 정수가 들어 있는 것은 해시가 다릅니다.
