[English](README.md) | **한국어**

# agentgw-admin — AgentGW 관리 콘솔 (선택 플러그인)

core 게이트웨이(`agentgw`)는 이 패키지 없이도 동작합니다. 콘솔이 필요할 때만 설치하세요.
콘솔로 할 수 있는 일:
- 관측
- 실행 중인 설정과 그 원본 보기
- 검증·감사를 거치고 되돌릴 수 있는 설정 변경

```bash
uv pip install -e plugins/agentgw-admin           # 또는: pip install agentgw[admin]
python -m agentgw_admin token --name platform --role editor   # 토큰을 딱 한 번 출력 + YAML 한 줄
```

```yaml
# gateway.yaml
plugins:
  admin:
    bind: "127.0.0.1:9101"        # 관리 리스너 (공개 MCP 리스너와 절대 같이 쓰지 않음)
    tokens:
      - { name: "ops-oncall", role: viewer, sha256: "<hex>" }
      - { name: "platform",   role: editor, sha256: "<hex>" }
    # tls: { cert: "admin.crt", key: "admin.key" }   # loopback이 아닌 주소에 열 때 필수
    # failures_per_minute: 10     # 클라이언트 IP당 인증 실패 허용 횟수, 넘으면 429
    # max_body_bytes: 1048576
```

## 리스너 경로

플러그인은 `PluginContext.add_listener`로 자기 리스너를 등록합니다. 게이트웨이와 같은 프로세스, 같은 이벤트 루프에서 돕니다.

| 경로 | 역할 | 비고 |
|---|---|---|
| `/admin/` | 없음 | `agentgw_admin/static/`의 SPA(`web/`에서 `pnpm build`로 빌드). 해시가 붙은 `assets/`는 바뀌지 않는 파일로 캐시하고, 그 밖의 경로는 `index.html`로 돌려줍니다. |
| `/admin/api/...` | viewer / editor | JSON만 사용. 오류는 `{error, message}` 형식. `docs/design/admin-console.md` 참고. |
| `/metrics` | viewer | Prometheus 텍스트. Prometheus·Grafana·Kibana 연동은 [모니터링 가이드](../../docs/monitoring.ko.md) 참고. |

## 보안

- **토큰:**
  - `Authorization: Bearer <token>`을 SHA-256 해시와 상수 시간으로 비교합니다.
  - 평문 토큰은 저장하지도, 로그에 남기지도 않습니다. 로그에는 토큰 이름만 남습니다.
  - 한 IP에서 1분에 10번 실패하면, 그 IP의 모든 요청이 `Retry-After`와 함께 429를 받습니다. 올바른 토큰이어도 마찬가지입니다.
- **역할:**
  - `viewer`: 모든 GET과 `/metrics`.
  - `editor`: 여기에 더해 `POST /config/validate`, `PUT /config`, `POST /config/rollback`.
- **CSRF:** 쿠키를 쓰지 않으므로 CSRF 공격 대상이 없습니다. SPA는 토큰을 `sessionStorage`에 둡니다.
- **모든 응답의 헤더:**
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`
  - `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`.
  - `/admin/api`와 `/metrics`에는 `Cache-Control: no-store`.
- **요청 본문:**
  - `application/json`이어야 합니다.
  - `max_body_bytes`를 넘을 수 없습니다.
  - 엄격하게 해석합니다(NaN, Infinity 불가).
- **설정 변경**은 core의 `ConfigManager`를 거치므로 core 규칙이 그대로 적용됩니다.
  - `If-Match` 버전 확인(오래된 버전이면 412)
  - 전체 검증(필드별 오류와 함께 422)
  - 원자적 쓰기, 이력 사본, 해시 체인 감사 기록

## 데모

```bash
cd examples/restaurant && ./run_demo.sh --admin   # 콘솔 http://127.0.0.1:9101/admin/
```

토큰은 `examples/restaurant/var/admin-tokens.txt`에 저장됩니다. 실행할 때마다 같은 editor 토큰을 쓰려면 `AGENTGW_ADMIN_TOKEN=<token>`을 설정하세요.
재시작해도 유지되는 개인 토큰을 만드는 방법은 [루트 README](../../README.ko.md#관리-콘솔시뮬레이터-접속)를 보세요.

## 테스트

```bash
cd plugins/agentgw-admin && ../../.venv/bin/python -m pytest --cov=agentgw_admin
```
