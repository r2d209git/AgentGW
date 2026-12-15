[English](monitoring.md) · **한국어**

# Prometheus · Grafana · Kibana 연동 가이드

관리 콘솔은 선택 설치입니다. 팀에서 이미 Prometheus, Grafana, Elastic 스택(Elasticsearch + Kibana)을 쓰고 있다면 게이트웨이의 지표와 이벤트를 그쪽으로 보낼 수 있습니다. 콘솔 대신 쓸 수도 있고 콘솔과 함께 쓸 수도 있습니다. 이 문서는 게이트웨이가 내보내는 데이터와 도구별 연결 방법을 설명합니다.

```mermaid
flowchart LR
  GW["AgentGW"]
  M["/metrics<br/>(Prometheus 텍스트)"]
  E["/admin/api/events<br/>(JSON, agentgw-admin 필요)"]
  DB[("var/agentgw.db<br/>usage 테이블")]
  GW --> M & E & DB
  M --> P["Prometheus"] --> G["Grafana"]
  P --> AM["Alertmanager"]
  M -. "Metricbeat (선택)" .-> ES
  E --> LS["Logstash"] --> ES["Elasticsearch"] --> K["Kibana"]
  DB --> LS
```

## 1. 게이트웨이가 내보내는 것

| 출처 | 내용 | 위치 | 관리 플러그인 필요? |
|---|---|---|---|
| **지표(metrics)** | Prometheus 텍스트 형식의 카운터와 지연 시간 히스토그램 | 관리 포트의 `/metrics`, **또는** 지표 전용 포트 | 아니요 (2.1 참고) |
| **이벤트** | 거부, CIBA 승인, 키 디렉터리 문제, 결과 불명 호출, 경보, 설정 변경 | `GET /admin/api/events` | 예 |
| **사용 기록** | 도구 호출 1건당 1행: 에이전트, 사용자, 도구, 권한 범위, 요금, 상태 | `metering.db_path`(기본 `var/agentgw.db`)의 SQLite `usage` 테이블 | 아니요 |
| **상태 확인** | `{"status":"ok"}` | 공개 포트의 `GET /healthz` | 아니요 |

지표와 이벤트에는 사용자 식별자 원문이 들어가지 않습니다. 이벤트에는 솔트를 넣은 해시(`user_hash`)만 있고, 지표에는 사용자 라벨이 아예 없습니다. 반면 `usage` 테이블에는 사용자 식별자 원문이 들어 있습니다. 서버 밖으로 보내기 전에 해시로 바꾸는 방법은 4.3에서 설명합니다.

## 2. Prometheus

### 2.1 수집 주소 고르기

**방법 A: 관리 플러그인 없이 게이트웨이만 쓸 때.** `gateway.yaml`에 지표 전용 리스너를 추가하고 재시작합니다.

```yaml
observability:
  metrics_bind: "127.0.0.1:9102"   # GET /metrics만 제공, 인증 없음
```

이 포트에는 **인증이 없습니다.** 루프백 주소나 Prometheus만 접근할 수 있는 사설망에만 여세요. 루프백이 아닌 주소에 바인드하면 게이트웨이가 경고 로그를 남깁니다.

**방법 B: 관리 플러그인을 설치했을 때.** `/metrics`는 관리 포트(기본 `127.0.0.1:9101`)에서 제공되고 **viewer** 토큰이 있어야 합니다. Prometheus 전용 토큰을 하나 만드세요.

```bash
.venv/bin/python -m agentgw_admin token --name prometheus --role viewer
# 출력된 sha256 줄을 plugins.admin.tokens에 넣고 재시작한 뒤, 토큰 값은 파일로 보관
echo -n '<토큰>' > /etc/prometheus/aci-viewer.token && chmod 600 /etc/prometheus/aci-viewer.token
```

### 2.2 `prometheus.yml`

```yaml
scrape_configs:
  # 방법 A: 지표 전용 포트
  - job_name: agentgw
    scrape_interval: 15s
    static_configs:
      - targets: ["10.0.0.20:9102"]          # 게이트웨이 인스턴스마다 한 줄

  # 방법 B: viewer 토큰으로 관리 포트 수집
  - job_name: agentgw-admin
    scrape_interval: 15s
    scheme: https                             # plugins.admin.tls를 설정한 경우. 아니면 http
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/aci-viewer.token
    static_configs:
      - targets: ["10.0.0.20:9101"]
```

연결 확인 방법:
- 방법 A: `curl -s http://127.0.0.1:9102/metrics | head`
- 방법 B: `curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9101/metrics | head`. 토큰 없이 요청하면 `401`이 옵니다.

게이트웨이를 여러 대 운영한다면(Redis 상태 저장소) 각 인스턴스를 모두 수집하세요. 그러면 모든 시계열에 `instance` 라벨이 붙으므로 쿼리에서 `sum()`으로 합치면 됩니다.

### 2.3 지표 목록

| 지표 | 종류 | 라벨 | 의미 |
|---|---|---|---|
| `agentgw_requests_total` | counter | `tool`, `result`(`ok`/`error`/`denied`), `code` | 모든 MCP 요청. `tool="none"`은 도구 호출이 아닌 요청(initialize, tools/list) |
| `agentgw_request_duration_seconds` | histogram | `tool` | 요청 전체 처리 시간. 버킷 범위는 5ms~30초 |
| `agentgw_upstream_requests_total` | counter | `outcome`(`ok`, `tool_error`, `upstream_error`, `unknown`, `not_sent`) | 서비스 호출. `unknown`은 서비스가 실제로 실행했는지 알 수 없는 경우 |
| `agentgw_upstream_duration_seconds` | histogram | (없음) | 서비스 응답 대기 시간 |
| `agentgw_denials_total` | counter | `reason`(`signature`, `token`, `dpop`, `scope`, `limit`, `rate_limited`, `step_up_required`, `step_up_denied`) | 거부 사유 |
| `agentgw_ciba_total` | counter | `outcome`(`approved`, `denied`, `timeout`, `unavailable`) | 사용자 재승인 결과 |
| `agentgw_directory_fetch_total` | counter | `outcome`(`hit`, `fetched`, `stale_served`, `throttled`, `failed`, `gone`, `blocked`, `unsigned`) | 에이전트 키 디렉터리 조회 |
| `agentgw_idempotency_total` | counter | `state`(`new`, `in_flight`, `done`, `conflict`, `quota`, `replayed`) | 멱등 키 처리 |
| `agentgw_receipts_total` | counter | `result`(`issued`, `denied`, `failed`) | 서명 영수증 발급 |
| `agentgw_alarms_total` | counter | `kind`(`upstream_unknown`, `receipt_failed`, `idem_complete_failed`, `metering_failed`, `detached_cancelled`, `event_persist_failed`) | 운영자가 확인해야 하는 상황 |
| `agentgw_state_errors_total` | counter | (없음) | 상태 저장소(메모리/Redis) 오류. 이때 에이전트는 503을 받음 |
| `agentgw_build_info` | info | `version` | 게이트웨이 버전 |
| `agentgw_config_version_info` | info | `sha` | 실행 중인 설정의 SHA-256. 설정을 고치면 바뀜 |
| `agentgw_config_audit_head` | info | `id` | 설정 감사 체인의 마지막 행. 값은 id와 같음 |

시계열은 값이 처음 올라간 뒤에야 나타나므로, 막 띄운 게이트웨이에서는 줄 수가 적습니다. 라벨 값은 정해진 목록 안에서만 쓰이고, 목록에 없는 값은 `other`로 묶입니다. 그래서 이상하게 동작하는 에이전트가 시계열을 무한정 늘릴 수 없습니다.

### 2.4 경보 규칙

아래 규칙을 `aci-alerts.yml`로 저장하고 `prometheus.yml`의 `rule_files:`에 추가하세요. 임곗값은 트래픽에 맞게 조정하면 됩니다.

```yaml
groups:
  - name: agentgw
    rules:
      - alert: AciUpstreamOutcomeUnknown
        expr: sum(increase(agentgw_upstream_requests_total{outcome="unknown"}[5m])) > 0
        labels: { severity: critical }
        annotations:
          summary: "결과 불명 호출 발생: 서비스가 실제로 실행했을 수 있음"
          description: "환불이나 재시도 전에 서비스와 대사하세요. 게이트웨이는 이 요청을 다시 실행하지 않습니다."

      - alert: AciReceiptFailed
        expr: sum(increase(agentgw_receipts_total{result="failed"}[5m])) > 0
        labels: { severity: critical }
        annotations:
          summary: "서명 영수증 기록 실패"

      - alert: AciAlarm
        expr: sum by (kind) (increase(agentgw_alarms_total[5m])) > 0
        labels: { severity: warning }
        annotations:
          summary: "게이트웨이 경보: {{ $labels.kind }}"

      - alert: AciStateStoreErrors
        expr: sum(increase(agentgw_state_errors_total[5m])) > 0
        labels: { severity: critical }
        annotations:
          summary: "상태 저장소(Redis) 오류: 에이전트가 503을 받는 중"

      - alert: AciDirectoryFailures
        expr: sum(increase(agentgw_directory_fetch_total{outcome=~"unsigned|failed|blocked"}[10m])) > 20
        labels: { severity: warning }
        annotations:
          summary: "에이전트 키 디렉터리 조회 실패 또는 서명 없음이 많음"

      - alert: AciDenialSpike
        expr: |
          sum(rate(agentgw_requests_total{result="denied"}[5m]))
            / clamp_min(sum(rate(agentgw_requests_total[5m])), 1e-9) > 0.3
        for: 10m
        labels: { severity: warning }
        annotations:
          summary: "요청의 30% 넘게 거부되는 중"

      - alert: AciConfigChanged
        expr: changes(agentgw_config_audit_head[5m]) > 0
        labels: { severity: info }
        annotations:
          summary: "게이트웨이 설정 변경됨. 변경 이력 또는 config_change 이벤트 확인"

      - alert: AciGatewayDown
        expr: up{job=~"agentgw.*"} == 0
        for: 2m
        labels: { severity: critical }
        annotations:
          summary: "Prometheus가 게이트웨이를 수집하지 못함"
```

**감사 기록을 서버 밖에 남기기.** Prometheus는 `agentgw_config_audit_head` 값의 변화를 시간순으로 보관합니다. DB 쓰기 권한이 있는 사람이 나중에 감사 체인의 끝부분을 지우면, DB의 마지막 id가 Prometheus에 남은 마지막 값보다 작아집니다. 감사할 때 두 값을 비교하세요.

## 3. Grafana

1. **데이터 소스 추가:** Connections → Data sources → Prometheus에서 Prometheus 주소를 입력합니다.
2. **대시보드 만들기:** 아래 표의 패널을 넣습니다. `instance` 변수를 추가하면 대시보드 하나로 모든 게이트웨이 인스턴스를 볼 수 있습니다. 변수 쿼리는 `label_values(agentgw_requests_total, instance)`로 하고 Multi-value와 Include All을 켭니다.

| 패널 | 시각화 | PromQL |
|---|---|---|
| 결과별 초당 요청 | Time series(누적) | `sum by (result) (rate(agentgw_requests_total{instance=~"$instance"}[$__rate_interval]))` |
| 거부 사유 | Time series 또는 Bar gauge | `sum by (reason) (increase(agentgw_denials_total{instance=~"$instance"}[$__range]))` |
| 많이 쓰인 도구 | Bar gauge | `topk(10, sum by (tool) (increase(agentgw_requests_total{tool!="none",instance=~"$instance"}[$__range])))` |
| 도구별 p95 지연 | Time series | `histogram_quantile(0.95, sum by (le, tool) (rate(agentgw_request_duration_seconds_bucket{instance=~"$instance"}[$__rate_interval])))` |
| 서비스 응답 p95 | Stat | `histogram_quantile(0.95, sum by (le) (rate(agentgw_upstream_duration_seconds_bucket{instance=~"$instance"}[$__rate_interval])))` |
| 결과 불명 호출 | Stat(0 초과 시 빨강) | `sum(increase(agentgw_upstream_requests_total{outcome="unknown",instance=~"$instance"}[$__range]))` |
| 사용자 승인 | Pie chart | `sum by (outcome) (increase(agentgw_ciba_total{instance=~"$instance"}[$__range]))` |
| 영수증 | Stat | `sum by (result) (increase(agentgw_receipts_total{instance=~"$instance"}[$__range]))` |
| 경보 | Table | `sum by (kind) (increase(agentgw_alarms_total{instance=~"$instance"}[$__range])) > 0` |
| 실행 버전과 설정 | Table(Format: Table, Instant) | `agentgw_build_info`, `agentgw_config_version_info` |

3. **설정 변경 표시:** 쿼리 `changes(agentgw_config_audit_head[1m]) > 0`으로 Annotation을 추가하면 설정을 바꾼 시점이 모든 그래프에 표시됩니다. 거부 건수나 지연 시간이 설정 변경 직후에 달라졌는지 바로 알 수 있습니다.

Prometheus Alertmanager 대신 Grafana에서 경보를 보내려면 2.4와 같은 식으로 Grafana 경보 규칙을 만드세요.

## 4. Kibana (Elastic 스택)

Kibana는 **개별 이벤트**(누가, 어떤 에이전트로, 어떤 코드 때문에 거부됐는지)와 **사용 기록**(과금, 에이전트별 보고서)을 보기에 알맞습니다. 지표도 Metricbeat를 거쳐 넣을 수 있습니다.

### 4.1 이벤트 → Elasticsearch (Logstash `http_poller`)

관리 플러그인과 viewer 토큰이 필요합니다(2.1 방법 B 참고). 이벤트 API는 최신순 JSON 배열을 돌려주며, 한 번에 최대 1000건까지 가져옵니다.

```json
{"id": 1797302629767717, "ts": 1797302629.767, "kind": "denied", "severity": "warning",
 "code": "aci_signature_invalid", "message": "signature: agent key directory unavailable",
 "tool": null, "agent": null, "user_hash": null}
```

필드 값은 다음과 같습니다.
- `kind`: `denied`, `ciba`, `directory`, `upstream_unknown`, `alarm`, `config_change` 중 하나
- `severity`: `info`, `warning`, `error`, `critical` 중 하나
- `id`: 고유하고 시간이 지날수록 커지는 값입니다. Elasticsearch 문서 id로 쓰면 같은 이벤트를 두 번 가져와도 문서가 하나 더 생기지 않고 기존 문서를 덮어씁니다.

```ruby
# /etc/logstash/conf.d/aci-events.conf
input {
  http_poller {
    urls => {
      aci_events => {
        method  => get
        url     => "https://10.0.0.20:9101/admin/api/events?limit=1000"
        headers => { "Authorization" => "Bearer ${AGENTGW_ADMIN_TOKEN}" }   # Logstash keystore에서 읽음
      }
    }
    schedule => { every => "15s" }
    codec    => "json"            # 배열 원소 하나가 이벤트 하나가 됨
  }
}
filter {
  date   { match => ["ts", "UNIX"] target => "@timestamp" }
  mutate { add_field => { "[service][name]" => "agentgw" } remove_field => ["@version"] }
}
output {
  elasticsearch {
    hosts       => ["https://es.internal:9200"]
    index       => "agentgw-events-%{+YYYY.MM}"
    document_id => "%{id}"
    # 클러스터 설정에 맞게 user/password 또는 api_key
  }
}
```

토큰은 파일에 적지 말고 `bin/logstash-keystore add AGENTGW_ADMIN_TOKEN`으로 보관하세요.

주의할 점:
- **보관 범위:** 게이트웨이는 최근 이벤트를 메모리에 둡니다(`observability.event_buffer`, 기본 5,000건). DB에도 저장되는 것은 `alarm`과 `config_change`뿐이고, `event_retention_days`(기본 90일) 동안 보관됩니다. 나머지 종류는 재시작 전이나 버퍼가 차기 전에 수집하지 못하면 사라집니다.
- **1회 조회 한도:** 한 번에 최대 1000건까지만 가져옵니다. 거부가 쏟아지는 공격 상황처럼 한 주기에 1000건이 넘게 생길 수 있다면 `every`를 줄이세요. 이벤트를 일부 놓쳐도 지표 `agentgw_denials_total`은 정확하게 유지됩니다.

### 4.2 지표 → Elasticsearch (Metricbeat, 선택)

Prometheus 없이 Kibana에서 지표를 보려면 Metricbeat Prometheus 모듈로 같은 `/metrics`를 수집합니다.

```yaml
# modules.d/prometheus.yml
- module: prometheus
  period: 15s
  metricsets: ["collector"]
  hosts: ["10.0.0.20:9102"]          # 방법 A. 방법 B라면 아래 토큰 설정 사용
  metrics_path: /metrics
  # bearer_token_file: /etc/metricbeat/aci-viewer.token
  # ssl.enabled: true
```

### 4.3 사용 기록 → Elasticsearch (Logstash `jdbc`)

`usage` 테이블은 과금 근거 데이터로, 도구 호출 1건마다 1행씩 쌓입니다. 게이트웨이는 SQLite WAL 모드로 쓰므로 같은 서버에서 읽어도 게이트웨이를 막지 않습니다. Logstash용 SQLite JDBC 드라이버(`sqlite-jdbc-*.jar`)를 받은 뒤 다음과 같이 설정합니다.

```ruby
# /etc/logstash/conf.d/aci-usage.conf
input {
  jdbc {
    jdbc_driver_library    => "/opt/logstash/drivers/sqlite-jdbc.jar"
    jdbc_driver_class      => "org.sqlite.JDBC"
    jdbc_connection_string => "jdbc:sqlite:/srv/aci/var/agentgw.db"
    jdbc_user              => ""
    schedule               => "*/1 * * * *"
    statement              => "SELECT id, ts, agent, user, tool, scope, unit, price_krw, status, request_id
                               FROM usage WHERE ts >= :sql_last_value ORDER BY ts"
    use_column_value       => true
    tracking_column        => "ts"
    tracking_column_type   => "numeric"
  }
}
filter {
  date { match => ["ts", "UNIX"] target => "@timestamp" }
  # usage 테이블에는 사용자 식별자 원문이 있음. 서버 밖으로 보내기 전에 키를 넣은 해시로 교체
  fingerprint { source => "user" target => "user_hash" method => "SHA256" key => "${AGENTGW_USER_HASH_KEY}" }
  mutate { remove_field => ["user", "@version"] }
}
output {
  elasticsearch {
    hosts       => ["https://es.internal:9200"]
    index       => "agentgw-usage-%{+YYYY.MM}"
    document_id => "%{id}"      # "ts >="는 마지막 1초를 다시 읽지만, id 덕분에 중복이 생기지 않음
  }
}
```

`status`는 `ok`, `denied`, `upstream_unknown` 중 하나이고, `price_krw`는 해당 호출의 요금입니다.

### 4.4 Kibana에서

1. **데이터 뷰:** Stack Management → Data views에서 `agentgw-events-*`와 `agentgw-usage-*`를 만들고, 시간 필드는 둘 다 `@timestamp`로 지정합니다.
2. **조사(Discover)에 쓸 만한 쿼리:**
   - `kind:denied and code:aci_signature_invalid`: 위조되거나 깨진 서명
   - `kind:upstream_unknown or kind:alarm`: 운영자가 대사해야 하는 건
   - `kind:config_change`: 설정 변경. 메시지에 변경 전후 SHA, 작성자, 감사 id, 메모가 들어 있음
   - `kind:ciba and code:denied`: 사용자가 거절한 결제
3. **대시보드 예시:**
   - `kind`별 시간대 이벤트 수
   - 거부 건수가 많은 `agent` 순위
   - 일별 `agent`별 `price_krw` 합계(에이전트별 청구서처럼 볼 수 있음)
   - `tool`·`status`별 호출 수
4. **경보:** Kibana Alerting에서 `agentgw-events-*`에 `severity:critical` 조건으로 "Elasticsearch query" 규칙을 만들면 2.4와 같은 상황을 잡을 수 있습니다.

## 5. 보안 점검 목록

- **지표 포트(방법 A):** 인증이 없습니다. 루프백이나 사설 인터페이스에만 바인드하고, 방화벽으로 Prometheus·Metricbeat 서버에서만 접근하도록 막으세요.
- **관리 포트(방법 B와 이벤트):**
  - 도구마다 별도 **viewer** 토큰(`prometheus`, `logstash`)을 만들어야 하나씩 폐기할 수 있습니다.
  - 이 도구들에는 editor 토큰을 절대 주지 마세요.
  - 다른 서버에서 접근한다면 `plugins.admin.tls`를 설정하세요.
- **토큰 보관:** 권한 600인 Prometheus `credentials_file`이나 Logstash keystore 같은 비밀 저장소에 두세요. 버전 관리되는 설정 파일에는 넣지 마세요.
- **개인정보:**
  - 이벤트와 지표에는 사용자 식별자 원문이 없지만, 사용 기록에는 있습니다. 내보내기 전에 `user`를 해시로 바꾸거나 지우세요(4.3).
  - 외부 저장소의 보관 기간이 개인정보 처리방침에 맞는지 확인하세요.
- **영수증과 설정 감사 체인**은 `var/agentgw.db`와 설정 이력에 있습니다. 제안서의 운영 전 점검 목록대로 백업하세요. 외부 도구에 있는 것은 사본이고 원본 기록이 아닙니다.

## 함께 보기

- [`gateway/README.ko.md`](../gateway/README.ko.md): `observability:`를 포함한 게이트웨이 전체 설정
- [`plugins/agentgw-admin/README.ko.md`](../plugins/agentgw-admin/README.ko.md): 관리 콘솔, 토큰, TLS
- [제안서 19장 D](https://r2d209git.github.io/AgentGW/agent-connect-interface.ko.html?lang=ko#integrate): 운영·모니터링 요약
