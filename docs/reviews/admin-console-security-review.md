# 관리 콘솔(phase 4) 보안 리뷰

- **대상**: core `aci_gateway/plugin.py`, `config_manager.py`, `config_edit.py`, `config_history.py`, `observability/`, 그리고 `plugins/aci-admin`(Python router, auth, static 서빙, `web/` SPA)입니다.
- **계약**: `docs/design/admin-console.md`
- **방식**: 읽기 전용으로 진행했습니다. 코드는 수정하지 않았고, PoC는 리뷰어 scratch 디렉터리에서 라이브 `gateway/src`와 `plugins/aci-admin/src`를 대상으로 실행했습니다.
- **PoC 위치**: `secreview-tmp/p4/test_admin_core.py`(6개 통과)와 `secreview-tmp/p4/admin/test_admin_plugin.py`(4개 통과)입니다.
- **심각도 기준**: 실제로 악용 가능한 문제를 기준으로 매겼습니다. editor 권한이 필요한 항목은 "editor 토큰 유출 또는 내부자"를 전제로 하고, 계약이 editor에게 허용하지 않은 범위를 넘는 경우에만 취약점으로 분류했습니다.

## 요약

| # | 심각도 | 제목 | 위치 |
|---|---|---|---|
| A1 | MEDIUM | `tools.*.rest.path`를 편집해 업스트림 대상을 바꿀 수 있음(SSRF와 사용자 식별자 유출). 재시작 전용인 `upstream` 제약이 우회됨 | `config.py:144-154`, `upstream/rest.py:322`, `config_edit.py:63` |
| A2 | MEDIUM | rate-limit 값을 63번 바꾸면 메모리 backend의 버킷 설정 상한(64)이 차서 모든 요청이 재시작 전까지 503 | `state/memory.py:31,99-103`, `app.py:_build_live` |
| A3 | LOW | 감사 체인이 키 없는 SHA-256이라 전체 재작성과 꼬리 삭제를 검증이 잡지 못함 | `config_history.py:291-353` |
| A4 | LOW | rollback이 보안 설정을 경고 없이 낮춤(require_dpop, 서명 디렉터리 강제, 제거된 디렉터리 복원) | `config_manager.py:208-223` |
| A5 | LOW | CIBA `timeout_s`를 핫 편집하면 실행 중인 CIBA 클라이언트와 in-flight TTL이 어긋나 멱등 키가 승인 대기 중에 만료될 수 있음 | `app.py:_build_runtime`, `transaction.py:_in_flight_ttl`, `ciba_guard.py:59` |
| A6 | LOW | IP별 실패 제한이 유효한 토큰까지 막음. 같은 IP를 쓰는 운영자 전원이 잠길 수 있음(DoS) | `aci_admin/deps.py:198-208` |
| A7 | LOW | redaction이 키 이름만 보므로 URL에 포함된 자격 증명이 노출됨 | `config_edit.py:31-32,149-157` |
| A8 | LOW | viewer가 영수증에서 원본 user `sub`를 볼 수 있고, `user_hash`는 솔트 없는 48비트라 역산 가능 | `observability/receipt_queries.py:93-100`, `observability/codec.py:14-20` |
| A9 | LOW | 편집 가능 범위가 계약보다 넓음(`service.operator`, ScopeInfo extra 키, approval_message) | `config_edit.py:59-71` |
| I1~I5 | 참고 | 플러그인 API 버전 검사가 사실상 동작하지 않음, entry point 이름 충돌, PluginContext의 비-redacted 설정, core `/metrics` 공개 bind, 영수증 검증 비용 | 아래 참조 |

CRITICAL 0 / HIGH 0 / MEDIUM 2 / LOW 7 / 참고 5

---

## 확인했고 문제가 없었던 항목

- **관리 토큰**
  - `secrets.token_urlsafe(32)`(256비트)로 생성하고, 설정에는 SHA-256 digest만 저장합니다.
  - `hmac.compare_digest`로 모든 항목을 끝까지 비교합니다(early exit 없음).
  - 토큰 길이는 512 이하로 제한됩니다.
  - 로그에는 토큰 이름만 남습니다.
- **역할**
  - viewer는 GET 엔드포인트, `/metrics`, `receipts/verify`만 쓸 수 있고, editor는 여기에 validate, PUT, rollback이 더해집니다.
  - 모든 라우트가 `require_*` dependency를 거칩니다.
  - 알 수 없는 `/admin/api/*`는 404를 반환합니다.
  - viewer가 PUT이나 rollback을 호출하면 403입니다(기존 테스트와 코드 확인).
- **X-Forwarded-For 우회**: 플러그인 리스너가 `uvicorn.Config(proxy_headers=False)`(`plugin.py:137-139`)를 쓰고, `_client_ip`는 `request.client.host`만 봅니다. XFF 값을 바꿔 보내도 같은 IP로 집계되어 429가 됩니다(PoC `test_f_xff_ignored`).
- **공개 리스너 노출**: 관리 라우트는 플러그인 리스너에만 있고, 공개 앱에는 등록되지 않습니다.
- **리스너 bind와 TLS**:
  - loopback이 아닌 bind에 TLS가 없으면 `dev.allow_insecure_admin` 없이는 기동을 거부합니다(`plugin.py:132-134`).
  - 포트 바인드에 실패하면 `PluginError`로 기동이 실패합니다.
- **static 경로 탈출**: `..`, `%2e%2e`, `..%2f`, 이중 슬래시(절대경로 join)를 모두 시도했고, `resolve()`와 `root in parents` 검사로 차단됨을 확인했습니다. 걸리는 요청은 404가 나거나 SPA의 index.html로 돌아갑니다(PoC `test_g_static_traversal`).
- **CSP와 XSS**:
  - 모든 응답(static 포함)에 계약의 CSP, nosniff, no-referrer, X-Frame-Options DENY, COOP, CORP가 붙습니다. API 응답에는 `no-store`가 붙습니다.
  - SPA에는 `dangerouslySetInnerHTML`, `innerHTML`, `eval`, 동적 `href`가 없습니다.
  - 빌드된 `index.html`에는 인라인 스크립트가 없습니다.
  - 토큰은 `sessionStorage`에만 저장합니다.
  - CSV는 `= + - @ TAB CR`로 시작하는 셀 앞에 `'`를 붙여 수식 주입을 막습니다.
- **설정 검증**:
  - `EditableConfig`가 `extra="forbid"`라서 재시작 전용 섹션(upstream, state, keys, plugins, 경로)을 넣으면 거부됩니다.
  - CIBA endpoint는 편집할 수 없습니다(`CibaEdit`는 숫자 3개만 허용).
  - 병합한 뒤 `GatewayConfig` 전체 검증(P3/P4 포함)을 거칩니다.
  - 디렉터리 URL은 https만 허용됩니다(`dev.allow_private_ips`가 켜진 경우는 예외). fetch 시점에도 SSRF 규칙이 다시 적용됩니다.
- **If-Match와 원자성**:
  - `_check_writable`은 asyncio lock 안에서 실행됩니다.
  - 파일은 같은 디렉터리의 임시 파일에 쓴 뒤 fsync, `os.replace`, 디렉터리 fsync 순으로 교체하고 원래 파일 권한을 유지합니다.
  - 검증, prepare, 쓰기 중 어디서 실패해도 snapshot은 바뀌지 않습니다.
  - 이력 sha는 `^[0-9a-f]{64}$`로 검증하므로 경로 탈출이 불가능하고, YAML은 `safe_load`로 읽습니다.
- **지표 라벨**: 모든 라벨은 고정된 허용 집합이나 설정의 도구 이름에서 오고, 그 밖의 값은 `other`가 됩니다(`metrics.py:68-74`, `catalog.py`). 이벤트에는 `user_hash`만 저장되고, 알람 메시지에도 원본 sub가 들어가지 않습니다(호출부 확인).
- **플러그인 로딩**:
  - `plugins:`에 명시된 이름만 `ep.load()`합니다. 설치돼 있어도 이름이 없으면 import하지 않습니다(`plugin.py:203-204`).
  - Protocol 충족 여부, `requires_api`, 이름 일치, 설정 모델 검증을 확인합니다.

---

## 발견 사항

### A1. [MEDIUM] `tools.*.rest.path`를 편집해 업스트림 호스트·포트를 바꿀 수 있음

- **위치**: `config.py:144-154`(`RestBinding.path`에 검증 없음), `upstream/rest.py:322`(`self._base + path` 문자열 연결), `config_edit.py:63`(tools 전체가 편집 가능)
- **원인**: 계약상 `upstream` 대상은 재시작 전용입니다. 그런데 REST URL을 `base_url + rest.path`로 단순 연결하므로, editor가 path 앞부분에 문자를 넣으면 다른 호스트로 보낼 수 있습니다.
  - `@evil.example/steal`을 넣으면 `http://upstream.test@evil.example/steal`이 되어, 원래 호스트가 userinfo로 바뀌고 실제 호스트는 evil.example이 됩니다.
  - `.evil.example/steal`을 넣으면 `http://upstream.test.evil.example/steal`이 되어 공격자 서브도메인으로 갑니다.
  - `:6379/x`을 넣으면 같은 호스트의 다른 내부 포트로 갑니다.
- **영향**:
  - 해당 도구를 호출할 때마다 `X-ACI-User`(원본 sub), `X-ACI-Agent`, scope, `Idempotency-Key`, 결제 인자 본문이 공격자 호스트로 전송됩니다.
  - 응답은 tool 결과로 에이전트에게 돌아갑니다. 업스트림 클라이언트에는 디렉터리 fetch에 있는 SSRF 가드(사설 IP 차단, pinning)가 없으므로, editor와 에이전트를 함께 가진 공격자는 내부 HTTP 서비스를 읽을 수 있습니다.
  - 이 모든 변경이 "검증 → 적용"을 정상적으로 통과합니다.
- **PoC**: `test_a_rest_path_redirects_upstream`의 세 경우가 모두 `validate().ok == True`이고 apply 후 실제 요청이 다음 URL로 나갔습니다.
  ```
  @evil.example/steal -> http://upstream.test@evil.example/steal headers: {'x-aci-user': 'user-8f2c', ...}
  .evil.example/steal -> http://upstream.test.evil.example/steal
  :6379/x            -> http://upstream.test:6379/x
  ```
- **수정안**:
  - `RestBinding.path`에 validator를 추가합니다. 반드시 `/`로 시작하고, `//`, `@`, `\`, `?`, `#`, 제어문자, 공백을 금지합니다.
  - URL은 `httpx.URL(base).copy_with(path=base_path + filled_path)`처럼 path만 교체하는 방식으로 조합합니다.
  - 조합 결과의 scheme, host, port가 `base_url`과 같은지 요청 직전에 검사해 다르면 거부합니다(설정 검증과 런타임 이중 방어).

### A2. [MEDIUM] rate-limit을 63번 편집하면 모든 요청이 503(재시작 전까지)

- **위치**: `state/memory.py:31`(`MAX_BUCKET_CONFIGS = 64`), `state/memory.py:99-103`, `app.py:_build_live`(설정마다 `RpmLimiter`를 새로 만듦)
- **원인**: 메모리 backend는 `(capacity, refill)` 조합마다 `RateLimiter`를 하나씩 만들고 해제하지 않습니다. `limits.rpm_per_agent`, `limits.rpm_per_user`, `authorization.ciba.max_per_minute`를 핫 편집할 때마다 새 조합이 생깁니다. rollback이나 되돌리기도 새 값이면 마찬가지입니다. 조합이 64개에 이르면 새로 적용된 값에 대해 `StateStoreError`가 나고, 이후 모든 요청이 `aci_unavailable`(503)이 됩니다. 이 상태는 재시작 전까지 풀리지 않습니다.
- **영향**: 공격이 없어도 운영자가 평범하게 튜닝을 반복하다 보면 전면 장애가 납니다. 메모리 backend는 기본값이므로 대부분의 단일 프로세스 배포가 대상입니다. 편집 적용은 성공으로 보고되므로 원인을 찾기도 어렵습니다.
- **PoC**: `test_d_rate_bucket_configs_exhausted`에서 `rpm_per_user`를 100, 101, … 순으로 적용했고, 63번째 편집 뒤 tool 호출이 `503 {"error":"aci_unavailable","message":"gateway state backend unavailable"}`가 되었습니다.
- **수정안**:
  - 버킷 키에 설정값 대신 용도(`agent`/`user`/`ciba`)를 쓰고, capacity와 refill은 호출 인자로 전달합니다(Lua 버전과 같은 방식).
  - 또는 최근에 쓰이지 않은 설정을 LRU로 정리합니다.
  - 최소한 `prepare` 단계에서 상한 초과를 감지해 적용 자체를 422로 거부해야 합니다.

### A3. [LOW] 감사 체인을 키 없이 전체 재작성하거나 꼬리를 삭제해도 검증을 통과함

- **위치**: `config_history.py:291-293`(`_row_hash` = 행 JSON의 sha256), `config_history.py:337-353`(`verify`)
- **원인**: 체인에 비밀 값(HMAC 키나 서명)이 없습니다. 그래서 `audit.db` 쓰기 권한만 있으면 다음 두 가지가 가능합니다.
  1. 모든 행의 author나 comment를 바꾼 뒤 prev_hash와 hash를 다시 계산할 수 있습니다.
  2. 마지막 N개 행을 삭제할 수 있습니다.

  두 경우 모두 `verify_audit()`가 `ok: True`를 반환합니다. 체인 head를 외부 어디에도 고정해 두지 않으므로 삭제를 탐지할 수 없습니다. 기존 테스트는 "한 필드만 바꾸고 재계산하지 않는" 경우만 확인합니다.
- **PoC**: `test_b_audit_rewrite_and_truncate`의 결과입니다. `after rewrite: {'ok': True, 'checked': 2}`, `after tail delete: {'ok': True, 'checked': 1}`
- **영향**: 호스트가 침해된 뒤(또는 파일시스템 접근권이 있는 내부자가) 누가 무엇을 바꿨는지를 은폐할 수 있습니다. 감사 체인은 이런 사후 추적을 위한 통제인데, 사실상 우발적 손상만 잡아냅니다.
- **수정안**:
  - 행 hash를 HMAC으로 계산하되, 키는 config 디렉터리 밖의 secret에 둡니다.
  - 또는 각 행을 영수증 서명 키나 별도 키로 JWS 서명합니다.
  - 체인 head(id, hash)를 영구 저장된 `config_change` 이벤트(`admin_events`, 다른 DB 파일)와 history `index.json`에도 기록하고, `verify`가 이 둘을 교차 확인하게 합니다.
  - 가능하면 외부 로그(syslog나 SIEM)로도 내보냅니다.

### A4. [LOW] rollback이 보안 설정을 경고 없이 이전 상태로 낮춤

- **위치**: `config_manager.py:208-223`, `aci_admin/api_config.py:102-115`
- **원인**: rollback은 과거 버전의 편집 가능 섹션 전체를 현재 규칙으로 검증만 한 뒤 바로 적용합니다. `validate()`가 계산한 `warnings`(`require_dpop is being turned off`, `directory.require_signed_response is being turned off`, 제거되는 도구 등)는 응답에 포함되지 않습니다. 확인 단계나 diff 미리보기를 강제하는 API도 없습니다. 이 때문에 나중에 강화한 설정이나 사고 대응으로 제거한 허용 디렉터리가 rollback 한 번으로 되살아납니다.
- **PoC**: `test_c_rollback_downgrades_silently`에서 `require_dpop: true`를 적용한 뒤 base 버전으로 rollback하자 `require_dpop`가 `False`가 되었습니다. 응답에는 snapshot만 있었고 경고는 없었습니다.
- **수정안**:
  - `POST /config/rollback`에 `dry_run`이나 `preview` 단계를 두어 diff와 warnings를 반환하게 합니다.
  - 보안을 낮추는 경고가 있으면 `confirm_downgrade: true` 없이는 409로 거부합니다.
  - rollback의 audit comment에 경고 목록을 함께 기록합니다.

### A5. [LOW] CIBA `timeout_s` 핫 편집이 실행 중인 CIBA 클라이언트에는 반영되지 않음(멱등 키 만료 가능)

- **위치**: `app.py:_build_runtime`(`HttpCibaClient`를 기동 시 설정으로 한 번만 생성), `transaction.py:_in_flight_ttl`, `ciba_guard.py:59`(pending TTL은 새 설정을 씀)
- **원인**: `authorization.ciba.timeout_s`와 `poll_interval_s`는 편집 가능합니다. 하지만 `rt.ciba`(`HttpCibaClient`)는 재생성되지 않으므로 계속 옛 timeout으로 폴링합니다. 반면 in-flight 멱등 TTL(`upstream + ciba.timeout + 60`)과 CIBA pending TTL은 새 값으로 계산됩니다.
  - 예를 들어 120초를 10초로 줄이면, 승인 대기 중이던 요청의 in-flight TTL은 80초가 되지만 실제 대기는 120초까지 이어집니다.
  - 그 사이 같은 키로 재시도가 오면 `new`로 판정되어 두 번째 CIBA 요청이 나갑니다(pending 표시도 70초 뒤 만료).
  - 사용자가 두 요청을 모두 승인하면 같은 Idempotency-Key로 결제가 두 번 실행됩니다.
  - `poll_interval_s`를 바꿔도 반영되지 않습니다(효과 없는 편집).
- **검증 수준**: 코드 경로로 확인했습니다. 실제 악용에는 사용자의 두 번 승인이 필요합니다.
- **수정안**:
  - `prepare`에서 CIBA 클라이언트도 새 설정으로 다시 만듭니다(CIBA 클라이언트를 `_Live`에 포함).
  - 또는 `timeout_s`, `poll_interval_s`를 재시작 전용으로 돌립니다.
  - in-flight TTL은 `max(옛 값, 새 값)`으로 계산합니다.

### A6. [LOW] 실패 제한이 유효한 토큰까지 막음(공유 IP에서 운영자 잠금)

- **위치**: `aci_admin/deps.py:198-208`
- **원인**: `retry_after(ip)` 검사가 인증보다 먼저 실행됩니다. 그래서 한 IP에서 잘못된 토큰이 10번 오면, 같은 IP의 **유효한 editor 토큰도 60초 동안 429**를 받습니다.
  - XFF를 신뢰하지 않으므로(정상 동작), TLS 종단 reverse proxy나 SSH 터널, 로컬 프록시 뒤에 있으면 모든 운영자가 같은 IP(프록시나 127.0.0.1)로 보입니다.
  - 공격자는 분당 10건만 보내도 사고 대응 중인 운영자를 콘솔에서 계속 막을 수 있습니다.
- **PoC**: `test_e_lockout_blocks_valid_tokens`에서 잘못된 토큰 10번 뒤 `EDITOR_TOKEN`으로 요청하자 `429, Retry-After: 60`이 돌아왔습니다.
- **참고**: 256비트 토큰은 무차별 대입이 불가능하므로, 실패 제한의 실질적 목적은 로그 노이즈와 자원 보호입니다.
- **수정안**: 먼저 인증을 시도하고, 유효한 토큰은 제한과 상관없이 통과시킵니다. 실패한 요청에만 limiter를 적용합니다. 운영 문서에는 프록시 뒤에 둘 때의 주의사항을 적습니다.

### A7. [LOW] redaction이 키 이름만 보므로 URL에 포함된 자격 증명이 노출됨

- **위치**: `config_edit.py:31-32`(`_SECRET_KEY` 정규식), `config_edit.py:149-157`
- **원인**: `secret|password|token|private|credential|sha256|redis_url`에 맞는 키만 가립니다. `upstream.base_url`, `upstream.url`, CIBA `endpoint`, AS JWKS URL처럼 값 안에 `https://user:pass@host`나 `?api_key=...`가 들어 있는 경우는 그대로 노출됩니다. 노출 경로는 viewer용 `GET /config`(`config`), `GET /config/history/{sha}`, validate diff입니다. (`token_endpoint`는 키 이름에 "token"이 있어 우연히 가려집니다.)
- **수정안**:
  - 문자열 값이 URL이면 userinfo와 민감한 쿼리 파라미터를 가립니다.
  - 아니면 redaction을 허용 목록 방식으로 바꿔, 알려진 비밀 아닌 필드만 보여 줍니다.
  - 설정 로드 시 URL에 userinfo가 있으면 경고하거나 거부합니다.

### A8. [LOW] 원본 user sub 노출과 `user_hash` 역산 가능성

- **위치**: `observability/receipt_queries.py:93-100`(`GET /receipts/{id}`가 디코드한 claims 전체를 반환), `receipts.py:102`(`"user": inp.user`), `observability/codec.py:14-20`
- **원인**:
  - 이벤트와 지표에서는 원본 식별자를 빼고 있지만, viewer(ops-oncall)는 영수증 상세에서 원본 `user` sub를 그대로 봅니다. raw JWS에도 들어 있습니다.
  - `user_hash`는 솔트 없는 `sha256(sub)`의 앞 12 hex(48비트)입니다. sub가 이메일, 전화번호, 순번처럼 추측 가능한 값이면 사전 대입으로 되돌릴 수 있습니다.
  - 계약은 "No raw user identifiers"를 요구하면서 동시에 영수증 decoded claims 노출도 정해 두고 있어, 두 요구가 충돌합니다.
- **수정안**:
  - viewer 응답에서는 영수증 `user` claim을 `user_hash`로 바꾸고 raw JWS는 editor 이상에게만 보여 줍니다. 아니면 계약에 이 예외를 명시합니다.
  - `user_hash`는 서버 비밀 키로 `HMAC-SHA256(key, sub)`를 계산한 값으로 바꿉니다.

### A9. [LOW] 편집 가능 범위가 계약보다 넓음

- **위치**: `config_edit.py:59-71`
- **원인**: 계약은 `service`를 "display fields only"로 정했지만, `EditableConfig`는 `ServiceConfig` 전체를 받습니다.
  - `service.operator`는 RAR `merchant`와 비교하는 값이므로(`rar.py:_detail_grant`), 바꾸면 모든 RAR grant가 거부되거나 다른 merchant 값과 일치하게 됩니다.
  - `ScopeInfo`는 extra 키를 허용하므로, editor가 넣은 임의 키가 공개 manifest(`/.well-known/aci.json`)에 그대로 게시됩니다.
  - `tools.*.approval_message`(사용자 기기의 CIBA 승인 문구)와 `service.name`도 핫 편집이 가능합니다. 따라서 editor 토큰이 유출되면 승인 문구를 오도하는 내용으로 바꿔 사용자를 속여 승인받을 수 있습니다.
- **수정안**:
  - `ServiceEdit(name, terms)`를 따로 두고 `operator`는 재시작 전용으로 돌립니다.
  - 편집 시 ScopeInfo extra 키는 허용 목록으로 제한합니다.
  - approval_message를 바꾸면 change warning을 띄웁니다.

---

## 참고 (취약점 아님 / 하드닝)

- **I1. 플러그인 API 버전 검사가 사실상 동작하지 않음**: `aci_admin/__init__.py:15`가 `requires_api = PLUGIN_API_VERSION`처럼 core의 상수를 그대로 가져옵니다. 그래서 core의 API 버전이 올라가도 플러그인이 자동으로 "호환"을 주장하게 되어 검사가 의미를 잃습니다. 리터럴 `1`로 고정해야 합니다.
- **I2. entry point 이름 충돌**: `_entry_points()`(`plugin.py:190-191`)는 같은 이름이 둘 있으면 마지막 것을 조용히 고릅니다. 다른 배포판이 `admin` 이름을 쓰면 대체될 수 있습니다. 이름이 중복되면 기동을 거부하고, 로드한 distribution 이름과 버전을 로그에 남기는 것을 권합니다.
- **I3. `PluginContext.config()`가 redaction되지 않은 `GatewayConfig`를 반환함**: 여기에는 `state.redis_url`의 비밀번호 등이 포함됩니다. 계약 문구("no access to keys/secrets")와 다릅니다. 플러그인은 같은 프로세스 안의 신뢰된 코드라 실질 위험은 낮습니다. 문서를 고치거나 redacted view만 노출하는 것을 권합니다.
- **I4. core `observability.metrics_bind`는 loopback이 아니어도 TLS와 인증 없이 열림**: 경고 로그만 남깁니다(`listener.py:79-81`). 노출되는 지표는 민감도가 낮지만(config sha, 도구 이름, 카운트), 관리 리스너와 정책이 일관되지 않습니다. 같은 규칙(non-loopback이면 `dev` 플래그 필요)을 적용할 것을 권합니다.
- **I5. 영수증 검증 비용**: viewer가 `POST /receipts/verify`를 범위 없이 호출하면 최대 10만 건의 Ed25519 검증을 수행합니다. 스레드에서 돌지만 반복 호출하면 CPU를 점유합니다. 동시 실행 1개 제한이나 결과 캐시를 권합니다.

---

## 중점 확인 항목별 결론

| 항목 | 결론 |
|---|---|
| 관리 토큰 인증, 역할 우회 | 문제 없음 |
| IP별 실패 제한 우회(XFF 등) | 우회 없음(`proxy_headers=False`). 다만 유효 토큰까지 막는 문제(A6) |
| 공개 리스너로 관리 경로 노출 | 노출 없음 |
| CSP·XSS | 문제 없음 |
| static 경로 탈출 | 차단됨 |
| 설정 적용: 검증 우회, 재시작 전용 항목 변경 | `rest.path`로 upstream 대상 변경 가능(A1). editor 범위 초과(A9) |
| 설정 적용: secret 노출과 redaction | URL 안의 자격 증명 노출(A7) |
| 설정 적용: 디렉터리 URL, CIBA endpoint SSRF | 디렉터리는 https 검사와 fetch 시 SSRF 가드가 있음. CIBA endpoint는 편집 불가. 대신 업스트림 SSRF가 A1로 열림 |
| 설정 적용: If-Match, 원자적 쓰기 | 문제 없음 |
| 이력·rollback으로 위험한 옛 설정 복원 | A4 |
| 핫 리로드 부작용 | A2, A5 |
| 감사 체인 위변조 | A3 |
| 지표·이벤트 PII, 라벨 카디널리티 | 라벨은 제한되어 있음. PII는 A8 |
| 플러그인 로딩(미지정 entry point, 버전 검사) | 명시된 플러그인만 로드함. 버전 검사 형식화(I1), 이름 충돌(I2) |
| 관리 리스너 bind·TLS 강제 | 강제됨. core metrics는 I4 |
