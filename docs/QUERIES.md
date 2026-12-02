# Useful queries

## PromQL (Prometheus / Grafana)

| Question | Query |
|---|---|
| Is every target up? | `up` |
| Requests per second (prod) | `sum(rate(webmail_http_requests_total{env="prod"}[5m]))` |
| p95 latency | `histogram_quantile(0.95, sum by (le) (rate(webmail_http_request_duration_seconds_bucket{env="prod"}[5m])))` |
| Slowest routes | `topk(3, histogram_quantile(0.95, sum by (le, route) (rate(webmail_http_request_duration_seconds_bucket{env="prod"}[5m]))))` |
| 5xx error ratio | `env:webmail_errors:ratio_rate5m{env="prod"}` |
| Failed logins per minute | `sum(rate(webmail_login_attempts_total{result="failure"}[1m])) * 60` |
| Security events by type | `sum by (type) (increase(webmail_security_events_total[15m]))` |
| VM CPU % | `100 * (1 - avg(rate(node_cpu_seconds_total{mode="idle"}[1m])))` |
| VM memory % | `100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)` |
| Container memory | `container_memory_working_set_bytes{name=~"webmail-.*"}` |
| Is the site reachable? | `probe_success{job="blackbox-http"}` |
| Synthetic journey OK? | `synthetic_check_success` |
| Slowest journey step | `topk(1, synthetic_step_duration_seconds)` |
| Latency z-score (anomaly) | `env:webmail_latency_seconds:p95_5m:zscore` |
| Apdex | `env:webmail_apdex:5m` |
| LCP p75 (real users) | `histogram_quantile(0.75, sum by (le) (rate(webmail_rum_lcp_seconds_bucket[15m])))` |
| Last gate decision | `devsecops_gate_status` (0 pass, 1 tickets, 2 blocked) |
| Findings by scanner | `devsecops_findings > 0` |
| Firing alerts | `ALERTS{alertstate="firing"}` |

Metric types used (course L2): **counters** `*_total`, read with `rate()` / `increase()`;
**gauges** (`webmail_http_requests_in_progress`, `synthetic_check_success`);
**histograms** `*_bucket` / `*_sum` / `*_count`, read with `histogram_quantile()`.

## LogQL (Loki / Grafana Explore)

| Question | Query |
|---|---|
| All webmail logs (prod) | `{service="webmail", env="prod"}` |
| Only warnings and errors | `{service="webmail", level=~"WARNING|ERROR"}` |
| Failed logins with user and IP | `{service="webmail"} \| json \| event="login_failure" \| line_format "{{.client_ip}} tried {{.user}}"` |
| Failed logins per minute | `sum(count_over_time({service="webmail"} \| json \| event="login_failure" [1m]))` |
| Top attacking IPs | `topk(5, sum by (client_ip) (count_over_time({service="webmail"} \| json \| event="login_failure" [15m])))` |
| IDOR attempts | `{service="webmail"} \| json \| event="access_denied"` |
| Everything about one request | `{service="webmail"} \| json \| trace_id="<id>"` |
| Synthetic failures | `{service="synthetic"} \| json \| level="ERROR"` |
| Slow resources seen by users | `{service="webmail"} \| json \| event="rum_slow_resources"` |
| Errors of any container | `{project="platform"} \|= "error"` |

Structure of a query (course L4): **selector** `{label="value"}` → **filter** `|=`, `!=`,
`|~` → **parser** `| json` → **label filter** `| event="..."` → **aggregation**
`count_over_time(...)`, `sum by (...)`.
