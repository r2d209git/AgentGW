**English** · [한국어](monitoring.ko.md)

# Connecting Prometheus, Grafana and Kibana

The admin console is optional. If your team already runs Prometheus, Grafana or the Elastic stack (Elasticsearch + Kibana), you can send the gateway's numbers and events there instead of, or as well as, using the console. This guide shows what the gateway exposes and how to connect each tool to it.

```mermaid
flowchart LR
  GW["ACI gateway"]
  M["/metrics<br/>(Prometheus text)"]
  E["/admin/api/events<br/>(JSON, needs agentgw-admin)"]
  DB[("var/agentgw.db<br/>usage table")]
  GW --> M & E & DB
  M --> P["Prometheus"] --> G["Grafana"]
  P --> AM["Alertmanager"]
  M -. "Metricbeat (optional)" .-> ES
  E --> LS["Logstash"] --> ES["Elasticsearch"] --> K["Kibana"]
  DB --> LS
```

## 1. What the gateway exposes

| Source | What it is | Where | Needs the admin plugin? |
|---|---|---|---|
| **Metrics** | Counters and latency histograms in Prometheus text format | `/metrics` on the admin port, **or** on a metrics-only port | No (see 2.1) |
| **Events** | Denials, CIBA approvals, key-directory problems, unknown upstream outcomes, alarms, config changes | `GET /admin/api/events` | Yes |
| **Usage records** | One row per tool call: agent, user, tool, scope, price, status | SQLite table `usage` in `metering.db_path` (default `var/agentgw.db`) | No |
| **Health** | `{"status":"ok"}` | `GET /healthz` on the public port | No |

Metrics and events never contain a raw user identifier. Events carry a salted hash (`user_hash`), and metrics have no user label at all. The `usage` table does hold the raw user subject; section 4.3 shows how to hash it before it leaves the server.

## 2. Prometheus

### 2.1 Choose a scrape endpoint

**Option A: gateway only, no admin plugin.** Add a metrics-only listener to `gateway.yaml` and restart:

```yaml
observability:
  metrics_bind: "127.0.0.1:9102"   # serves GET /metrics only, no authentication
```

This port has **no authentication**. Keep it on loopback or on a private network that only Prometheus can reach. The gateway logs a warning if you bind it to a non-loopback address.

**Option B: the admin plugin is installed.** `/metrics` is served on the admin port (default `127.0.0.1:9101`) and requires a **viewer** token. Create a token just for Prometheus:

```bash
.venv/bin/python -m agentgw_admin token --name prometheus --role viewer
# Put the printed sha256 line under plugins.admin.tokens, restart, then store the token itself in a file:
echo -n '<token>' > /etc/prometheus/aci-viewer.token && chmod 600 /etc/prometheus/aci-viewer.token
```

### 2.2 `prometheus.yml`

```yaml
scrape_configs:
  # Option A: metrics-only port
  - job_name: agentgw
    scrape_interval: 15s
    static_configs:
      - targets: ["10.0.0.20:9102"]          # one entry per gateway instance

  # Option B: admin port with a viewer token
  - job_name: agentgw-admin
    scrape_interval: 15s
    scheme: https                             # when plugins.admin.tls is set; otherwise http
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/aci-viewer.token
    static_configs:
      - targets: ["10.0.0.20:9101"]
```

To check the setup:
- Option A: `curl -s http://127.0.0.1:9102/metrics | head`
- Option B: `curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9101/metrics | head`. Without the token, it returns `401`.

If you run several gateway instances (Redis state), scrape each one. Every series then carries an `instance` label, and your queries `sum()` across instances.

### 2.3 Metric reference

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `agentgw_requests_total` | counter | `tool`, `result` (`ok`/`error`/`denied`), `code` | Every MCP request. `tool="none"` covers non-tool calls (initialize, tools/list) |
| `agentgw_request_duration_seconds` | histogram | `tool` | End-to-end request time. Buckets run from 5 ms to 30 s |
| `agentgw_upstream_requests_total` | counter | `outcome` (`ok`, `tool_error`, `upstream_error`, `unknown`, `not_sent`) | Calls to your service. `unknown` means the service may or may not have executed the call |
| `agentgw_upstream_duration_seconds` | histogram | (none) | Time spent waiting for your service |
| `agentgw_denials_total` | counter | `reason` (`signature`, `token`, `dpop`, `scope`, `limit`, `rate_limited`, `step_up_required`, `step_up_denied`) | Why requests were refused |
| `agentgw_ciba_total` | counter | `outcome` (`approved`, `denied`, `timeout`, `unavailable`) | Results of user re-approval |
| `agentgw_directory_fetch_total` | counter | `outcome` (`hit`, `fetched`, `stale_served`, `throttled`, `failed`, `gone`, `blocked`, `unsigned`) | Agent key-directory lookups |
| `agentgw_idempotency_total` | counter | `state` (`new`, `in_flight`, `done`, `conflict`, `quota`, `replayed`) | Idempotency-Key handling |
| `agentgw_receipts_total` | counter | `result` (`issued`, `denied`, `failed`) | Signed receipts written |
| `agentgw_alarms_total` | counter | `kind` (`upstream_unknown`, `receipt_failed`, `idem_complete_failed`, `metering_failed`, `detached_cancelled`, `event_persist_failed`) | Situations an operator must look at |
| `agentgw_state_errors_total` | counter | (none) | State store (memory/Redis) failures. Each one is returned to the agent as a 503 |
| `agentgw_build_info` | info | `version` | Gateway version |
| `agentgw_config_version_info` | info | `sha` | SHA-256 of the running config. It changes when someone edits the config |
| `agentgw_config_audit_head` | info | `id` | Last row of the config audit chain. The value equals the id |

A series appears only after its first increment, so a fresh gateway shows fewer lines. Label values come from fixed lists, and any unknown value is folded into `other`. A misbehaving agent therefore cannot create an unbounded number of series.

### 2.4 Alert rules

Save the rules as `aci-alerts.yml` and add the file under `rule_files:` in `prometheus.yml`. Adjust the thresholds to your traffic.

```yaml
groups:
  - name: agentgw
    rules:
      - alert: AciUpstreamOutcomeUnknown
        expr: sum(increase(agentgw_upstream_requests_total{outcome="unknown"}[5m])) > 0
        labels: { severity: critical }
        annotations:
          summary: "Calls with unknown outcome: the service may have executed them"
          description: "Reconcile these requests with the service before refunding or retrying. The gateway will not re-run them."

      - alert: AciReceiptFailed
        expr: sum(increase(agentgw_receipts_total{result="failed"}[5m])) > 0
        labels: { severity: critical }
        annotations:
          summary: "Signed receipts could not be written"

      - alert: AciAlarm
        expr: sum by (kind) (increase(agentgw_alarms_total[5m])) > 0
        labels: { severity: warning }
        annotations:
          summary: "Gateway alarm: {{ $labels.kind }}"

      - alert: AciStateStoreErrors
        expr: sum(increase(agentgw_state_errors_total[5m])) > 0
        labels: { severity: critical }
        annotations:
          summary: "State store (Redis) failing: agents are receiving 503"

      - alert: AciDirectoryFailures
        expr: sum(increase(agentgw_directory_fetch_total{outcome=~"unsigned|failed|blocked"}[10m])) > 20
        labels: { severity: warning }
        annotations:
          summary: "Many agent key-directory lookups are failing or unsigned"

      - alert: AciDenialSpike
        expr: |
          sum(rate(agentgw_requests_total{result="denied"}[5m]))
            / clamp_min(sum(rate(agentgw_requests_total[5m])), 1e-9) > 0.3
        for: 10m
        labels: { severity: warning }
        annotations:
          summary: "More than 30% of requests are being denied"

      - alert: AciConfigChanged
        expr: changes(agentgw_config_audit_head[5m]) > 0
        labels: { severity: info }
        annotations:
          summary: "Gateway config was changed. See the change history or the config_change event"

      - alert: AciGatewayDown
        expr: up{job=~"agentgw.*"} == 0
        for: 2m
        labels: { severity: critical }
        annotations:
          summary: "Prometheus cannot scrape the gateway"
```

**Keeping an audit record off the server.** Prometheus keeps the history of `agentgw_config_audit_head`. Suppose someone with write access to the database later deletes the end of the audit chain. The last id in the database is then lower than the last value Prometheus recorded. Compare the two during audits.

## 3. Grafana

1. **Add the data source.** Go to Connections → Data sources → Prometheus, then enter your Prometheus URL.
2. **Create a dashboard** with the panels below. Add a variable named `instance` so that one dashboard covers every gateway instance. Use the query `label_values(agentgw_requests_total, instance)` and enable Multi-value and Include All.

| Panel | Visualization | PromQL |
|---|---|---|
| Requests per second by result | Time series (stacked) | `sum by (result) (rate(agentgw_requests_total{instance=~"$instance"}[$__rate_interval]))` |
| Denial reasons | Time series or bar gauge | `sum by (reason) (increase(agentgw_denials_total{instance=~"$instance"}[$__range]))` |
| Top tools | Bar gauge | `topk(10, sum by (tool) (increase(agentgw_requests_total{tool!="none",instance=~"$instance"}[$__range])))` |
| p95 latency by tool | Time series | `histogram_quantile(0.95, sum by (le, tool) (rate(agentgw_request_duration_seconds_bucket{instance=~"$instance"}[$__rate_interval])))` |
| Upstream p95 | Stat | `histogram_quantile(0.95, sum by (le) (rate(agentgw_upstream_duration_seconds_bucket{instance=~"$instance"}[$__rate_interval])))` |
| Unknown outcomes | Stat (red above 0) | `sum(increase(agentgw_upstream_requests_total{outcome="unknown",instance=~"$instance"}[$__range]))` |
| User approvals | Pie chart | `sum by (outcome) (increase(agentgw_ciba_total{instance=~"$instance"}[$__range]))` |
| Receipts | Stat | `sum by (result) (increase(agentgw_receipts_total{instance=~"$instance"}[$__range]))` |
| Alarms | Table | `sum by (kind) (increase(agentgw_alarms_total{instance=~"$instance"}[$__range])) > 0` |
| Running version and config | Table (format: Table, instant) | `agentgw_build_info` and `agentgw_config_version_info` |

3. **Mark config changes.** Add an annotation with the query `changes(agentgw_config_audit_head[1m]) > 0`. Each graph then shows a marker at every config edit, so you can see when a change in denials or latency followed a settings change.

To send alerts from Grafana instead of Prometheus Alertmanager, create Grafana alert rules with the same expressions as in section 2.4.

## 4. Kibana (Elastic stack)

Use Kibana for **individual events**, such as who was denied, by which agent, and with which code. Use it also for **usage records**, such as billing and per-agent reports. Metrics can also go to Kibana through Metricbeat.

### 4.1 Events → Elasticsearch (Logstash `http_poller`)

This requires the admin plugin and a viewer token (see 2.1, option B). The events API returns a JSON array, newest first, with up to 1000 items per call:

```json
{"id": 1797302629767717, "ts": 1797302629.767, "kind": "denied", "severity": "warning",
 "code": "aci_signature_invalid", "message": "signature: agent key directory unavailable",
 "tool": null, "agent": null, "user_hash": null}
```

The fields take these values:
- `kind` is one of `denied`, `ciba`, `directory`, `upstream_unknown`, `alarm` or `config_change`.
- `severity` is `info`, `warning`, `error` or `critical`.
- `id` is unique and increases over time. Use it as the Elasticsearch document id: when the same event is polled twice, it overwrites the same document instead of creating a duplicate.

```ruby
# /etc/logstash/conf.d/aci-events.conf
input {
  http_poller {
    urls => {
      aci_events => {
        method  => get
        url     => "https://10.0.0.20:9101/admin/api/events?limit=1000"
        headers => { "Authorization" => "Bearer ${AGENTGW_ADMIN_TOKEN}" }   # from the Logstash keystore
      }
    }
    schedule => { every => "15s" }
    codec    => "json"            # the array is split into one event per element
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
    # user/password or api_key, as your cluster requires
  }
}
```

Store the token with `bin/logstash-keystore add AGENTGW_ADMIN_TOKEN` instead of writing it in the file.

Limits to keep in mind:
- **Most events live only in memory.** The gateway keeps recent events in a buffer (`observability.event_buffer`, default 5,000). Only `alarm` and `config_change` are also written to the database, where they are kept for `event_retention_days` (default 90). All other kinds are lost if they are not collected before a restart or before the buffer fills.
- **Each poll returns at most 1000 events.** If more than about 1000 events can arrive in one interval, shorten `every`. This can happen, for example, during an attack that triggers many denials. Even when some events are missed, the `agentgw_denials_total` metric stays exact.

### 4.2 Metrics → Elasticsearch (Metricbeat, optional)

To get metrics into Kibana without running Prometheus, point the Metricbeat Prometheus module at the same `/metrics` endpoint:

```yaml
# modules.d/prometheus.yml
- module: prometheus
  period: 15s
  metricsets: ["collector"]
  hosts: ["10.0.0.20:9102"]          # option A; for option B, set the bearer token below
  metrics_path: /metrics
  # bearer_token_file: /etc/metricbeat/aci-viewer.token
  # ssl.enabled: true
```

### 4.3 Usage records → Elasticsearch (Logstash `jdbc`)

The `usage` table is the source for billing and holds one row per tool call. The gateway writes it in SQLite WAL mode, so a reader on the same server does not block the gateway. Download the SQLite JDBC driver (`sqlite-jdbc-*.jar`) for Logstash, then use this pipeline:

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
  # The usage table holds the raw user subject. Replace it with a keyed hash before it leaves the server.
  fingerprint { source => "user" target => "user_hash" method => "SHA256" key => "${AGENTGW_USER_HASH_KEY}" }
  mutate { remove_field => ["user", "@version"] }
}
output {
  elasticsearch {
    hosts       => ["https://es.internal:9200"]
    index       => "agentgw-usage-%{+YYYY.MM}"
    document_id => "%{id}"      # "ts >=" re-reads the last second; the id keeps that idempotent
  }
}
```

`status` is `ok`, `denied` or `upstream_unknown`. `price_krw` is the fee for that call.

### 4.4 In Kibana

1. **Create data views.** Go to Stack Management → Data views. Create `agentgw-events-*` and `agentgw-usage-*`, each with `@timestamp` as the time field.
2. **Use Discover to investigate.** Useful queries:
   - `kind:denied and code:aci_signature_invalid`: forged or broken signatures
   - `kind:upstream_unknown or kind:alarm`: cases an operator must reconcile
   - `kind:config_change`: config changes. The message contains the before and after SHA, the author, the audit id and the comment
   - `kind:ciba and code:denied`: payments the user refused
3. **Build dashboards.** Some ideas:
   - Events over time, split by `kind`
   - Top `agent` values by denial count
   - Usage: sum of `price_krw` by `agent` per day, which gives a per-agent invoice view
   - Usage: calls by `tool` and `status`
4. **Set up alerts.** In Kibana Alerting, an "Elasticsearch query" rule on `agentgw-events-*` with `severity:critical` covers the same cases as section 2.4.

## 5. Security checklist

- **Metrics port (option A).** It has no authentication. Bind it to loopback or a private interface, and use a firewall so that only the Prometheus or Metricbeat hosts can reach it.
- **Admin port (option B and events).**
  - Give each tool its own **viewer** token (`prometheus`, `logstash`), so you can revoke each one separately.
  - Never give these tools an editor token.
  - Set `plugins.admin.tls` when other hosts can reach the port.
- **Tokens.** Keep them in a secret store, such as a Prometheus `credentials_file` with mode 600 or the Logstash keystore. Do not put them in config files under version control.
- **Personal data.**
  - Events and metrics contain no raw user identifiers. Usage rows do, so hash or drop `user` before you ship them (section 4.3).
  - Check retention periods against your privacy policy.
- **Receipts and the config audit chain** stay in `var/agentgw.db` and the config history. Back them up as described in the proposal's pre-production checklist. External tools hold a copy, not the record.

## See also

- [`gateway/README.md`](../gateway/README.md): every gateway setting, including `observability:`
- [`plugins/agentgw-admin/README.md`](../plugins/agentgw-admin/README.md): admin console, tokens, TLS
- [Proposal ch. 19-D](https://r2d209git.github.io/ACI/agent-connect-interface.html?lang=en#integrate): summary of operations and monitoring
