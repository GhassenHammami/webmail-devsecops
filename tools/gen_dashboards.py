#!/usr/bin/env python3
"""Generates the Grafana dashboards (platform/grafana/dashboards/*.json).

Dashboards are code: edit this file and re-run `python3 tools/gen_dashboards.py`
instead of editing JSON by hand.
"""
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "platform" / "grafana" / "dashboards"
PROM = {"type": "prometheus", "uid": "prometheus"}
LOKI = {"type": "loki", "uid": "loki"}

GREEN, YELLOW, ORANGE, RED, BLUE, GREY = "#2f9e6e", "#e0b400", "#e07b00", "#d93b3b", "#3b6fd9", "#8a94a6"

_id = 0


def _next():
    global _id
    _id += 1
    return _id


def tgt(expr, legend="", ref="A", instant=False, ds=PROM):
    t = {"datasource": ds, "expr": expr, "legendFormat": legend, "refId": ref}
    if instant:
        t["instant"] = True
        t["range"] = False
        if ds is LOKI:
            t["queryType"] = "instant"
    return t


def thresholds(*steps):
    """steps: (color, value) ... first value must be None (base)."""
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for c, v in steps]}


def panel(kind, title, pos, targets, unit=None, desc=None, ds=PROM, **extra):
    x, y, w, h = pos
    p = {
        "id": _next(), "type": kind, "title": title, "datasource": ds,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": targets,
        "fieldConfig": {"defaults": {}, "overrides": []},
        "options": {},
    }
    if unit:
        p["fieldConfig"]["defaults"]["unit"] = unit
    if desc:
        p["description"] = desc
    for k, v in extra.items():
        if k == "defaults":
            p["fieldConfig"]["defaults"].update(v)
        elif k == "overrides":
            p["fieldConfig"]["overrides"] = v
        else:
            p[k] = v
    return p


def stat(title, pos, expr, unit=None, th=None, mappings=None, desc=None, legend="", decimals=None,
         color_mode="background", text_mode="value"):
    d = {"color": {"mode": "thresholds"}}
    if th:
        d["thresholds"] = th
    if mappings:
        d["mappings"] = mappings
    if decimals is not None:
        d["decimals"] = decimals
    p = panel("stat", title, pos, [tgt(expr, legend, instant=True)], unit, desc, defaults=d)
    p["options"] = {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                    "colorMode": color_mode, "graphMode": "none", "textMode": text_mode,
                    "justifyMode": "center", "orientation": "auto"}
    return p


def ts(title, pos, targets, unit=None, desc=None, stack=False, fill=10, bars=False, overrides=None,
       min_=None, max_=None):
    d = {"color": {"mode": "palette-classic"},
         "custom": {"lineWidth": 2, "fillOpacity": fill, "showPoints": "never",
                    "drawStyle": "bars" if bars else "line", "spanNulls": True,
                    "stacking": {"mode": "normal" if stack else "none", "group": "A"}}}
    if min_ is not None:
        d["min"] = min_
    if max_ is not None:
        d["max"] = max_
    p = panel("timeseries", title, pos, targets, unit, desc, defaults=d, overrides=overrides or [])
    p["options"] = {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                    "tooltip": {"mode": "multi", "sort": "desc"}}
    return p


def bargauge(title, pos, targets, unit=None, th=None, desc=None, minimum=None):
    d = {"color": {"mode": "thresholds"}}
    if th:
        d["thresholds"] = th
    if minimum is not None:
        d["min"] = minimum
    p = panel("bargauge", title, pos, targets, unit, desc, defaults=d)
    p["options"] = {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                    "orientation": "horizontal", "displayMode": "gradient", "showUnfilled": True,
                    "valueMode": "color", "namePlacement": "left", "sizing": "auto"}
    return p


def logs(title, pos, expr, desc=None):
    p = panel("logs", title, pos, [tgt(expr, ds=LOKI)], desc=desc, ds=LOKI)
    p["options"] = {"showTime": True, "wrapLogMessage": True, "prettifyLogMessage": False,
                    "enableLogDetails": True, "sortOrder": "Descending", "dedupStrategy": "none"}
    return p


def table(title, pos, targets, desc=None, ds=PROM, hide=None):
    p = panel("table", title, pos, targets, desc=desc, ds=ds)
    p["options"] = {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}}
    p["transformations"] = [{"id": "organize", "options": {
        "excludeByName": {k: True for k in (hide or [])}, "renameByName": {}}}]
    return p


def text(title, pos, md):
    p = panel("text", title, pos, [])
    p.pop("datasource")
    p["options"] = {"mode": "markdown", "content": md}
    return p


def row(title, y, collapsed=False):
    return {"id": _next(), "type": "row", "title": title, "collapsed": collapsed,
            "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}, "panels": []}


GATE_MAP = [{"type": "value", "options": {
    "0": {"text": "PASSED", "color": GREEN},
    "1": {"text": "PASSED + TICKETS", "color": YELLOW},
    "2": {"text": "BLOCKED", "color": RED}}},
    {"type": "special", "options": {"match": "null", "result": {"text": "no run yet", "color": GREY}}}]
UPDOWN_MAP = [{"type": "value", "options": {
    "0": {"text": "FAILING", "color": RED}, "1": {"text": "OK", "color": GREEN}}}]

ANNOTATIONS = {"list": [
    {"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"}, "enable": True,
     "hide": True, "iconColor": "rgba(0, 211, 255, 1)", "name": "Annotations & Alerts",
     "type": "dashboard"},
    {"datasource": PROM, "enable": True, "iconColor": BLUE, "name": "Deployments (prod)",
     "expr": "changes(devsecops_deploy_timestamp_seconds[1m]) > 0", "step": "30s",
     "titleFormat": "Deployed to prod", "textFormat": "commit {{sha}}", "tagKeys": "sha"},
    {"datasource": PROM, "enable": True, "iconColor": RED, "name": "Security gate blocked",
     "expr": "changes(devsecops_gate_last_run_timestamp_seconds[1m]) > 0 and on(stage) devsecops_gate_status == 2",
     "step": "30s", "titleFormat": "Gate blocked", "textFormat": "stage {{stage}}", "tagKeys": "stage"},
]}


def dashboard(uid, title, panels, desc, tags, refresh="10s", time_from="now-1h"):
    return {
        "uid": uid, "title": title, "description": desc, "tags": tags,
        "editable": True, "graphTooltip": 1, "refresh": refresh, "schemaVersion": 39,
        "time": {"from": time_from, "to": "now"},
        "timepicker": {"refresh_intervals": ["5s", "10s", "30s", "1m", "5m"]},
        "annotations": ANNOTATIONS, "templating": {"list": []},
        "links": [{"title": "Dashboards", "type": "dashboards", "tags": ["securemail"],
                   "asDropdown": True, "includeVars": False, "keepTime": True}],
        "panels": panels,
    }


# ============================================================== 00 Overview
def overview():
    P = []
    P.append(text("", (0, 0, 24, 2), (
        "**SecureMail platform**: one view of security (CI/CD gates) and operations "
        "(availability, performance, user experience) for the **prod** environment. "
        "Blue markers = deployments, red markers = blocked security gates.")))
    y = 2
    P += [
        stat("Availability (1 h)", (0, y, 3, 4), 'env:webmail_availability:ratio_1h{env="prod"}', "percentunit",
             thresholds((RED, None), (YELLOW, 0.99), (GREEN, 0.995)), decimals=2,
             desc="Share of successful black-box HTTP probes. SLO: 99.5%."),
        stat("User journey", (3, y, 3, 4), 'max(synthetic_check_success{env="prod"})', None,
             mappings=UPDOWN_MAP, desc="Last synthetic browser run: login, read, search, send."),
        stat("p95 latency", (6, y, 3, 4), 'env:webmail_latency_seconds:p95_5m{env="prod"}', "s",
             thresholds((GREEN, None), (YELLOW, 0.3), (RED, 0.5)), decimals=3),
        stat("Error rate", (9, y, 3, 4), 'env:webmail_errors:ratio_rate5m{env="prod"}', "percentunit",
             thresholds((GREEN, None), (YELLOW, 0.01), (RED, 0.05)), decimals=2),
        stat("Apdex (T=0.3s)", (12, y, 3, 4), 'env:webmail_apdex:5m{env="prod"}', None,
             thresholds((RED, None), (YELLOW, 0.85), (GREEN, 0.94)), decimals=2),
        stat("Gate: code & deps", (15, y, 3, 4), 'devsecops_gate_status{stage="build"}', None,
             mappings=GATE_MAP, desc="SAST, SCA, secrets, image scan of the last pipeline run."),
        stat("Gate: running app", (18, y, 3, 4), 'devsecops_gate_status{stage="dast"}', None,
             mappings=GATE_MAP, desc="OWASP ZAP scan of the TEST deployment."),
        stat("Blocking findings", (21, y, 3, 4), 'sum(devsecops_findings_blocking)', None,
             thresholds((GREEN, None), (RED, 1))),
    ]
    y += 4
    P += [
        ts("Latency p95 vs. baseline", (0, y, 12, 8), [
            tgt('env:webmail_latency_seconds:p95_5m{env="prod"}', "p95", "A"),
            tgt('env:webmail_latency_seconds:p95_5m:avg1h{env="prod"}', "baseline (1 h average)", "B"),
            tgt('env:webmail_latency_seconds:p95_5m:avg1h{env="prod"} + 3 * env:webmail_latency_seconds:p95_5m:stddev1h{env="prod"}',
                "anomaly threshold (baseline + 3 sigma)", "C"),
        ], "s", desc="Anomaly = sudden break from the baseline (course L2).", fill=0,
           overrides=[{"matcher": {"id": "byName", "options": "anomaly threshold (baseline + 3 sigma)"},
                       "properties": [{"id": "custom.lineStyle", "value": {"fill": "dash", "dash": [6, 6]}},
                                      {"id": "color", "value": {"mode": "fixed", "fixedColor": RED}}]},
                      {"matcher": {"id": "byName", "options": "baseline (1 h average)"},
                       "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": GREY}}]}]),
        ts("Traffic vs. failed logins (security ↔ performance)", (12, y, 12, 8), [
            tgt('env:webmail_requests:rate5m{env="prod"}', "requests/s", "A"),
            tgt('sum(rate(webmail_login_attempts_total{env="prod",result=~"failure|blocked"}[1m]))', "failed logins/s", "B"),
            tgt('sum(rate(webmail_security_events_total{env="prod"}[1m]))', "security events/s", "C"),
        ], "reqps", desc="Correlate load spikes with attack signals: brute force, scanners, IDOR probing."),
    ]
    y += 8
    P += [
        bargauge("Findings in the last pipeline run", (0, y, 8, 8), [
            tgt('sum by (severity) (devsecops_findings) > 0', "{{severity}}", instant=True)], None,
            thresholds((BLUE, None), (YELLOW, 1)), minimum=0),
        table("Firing alerts", (8, y, 16, 8), [
            tgt('ALERTS{alertstate="firing"}', instant=True)],
            hide=["Time", "__name__", "alertstate", "Value", "job", "instance", "platform"]),
    ]
    y += 8
    P.append(logs("Security events (prod)", (0, y, 24, 9),
                  '{service="webmail", env="prod"} | json | event=~"login_failure|rate_limited|access_denied|csrf_failure|server_error"'))
    return dashboard("securemail-overview", "SecureMail · Overview", P,
                     "Security + availability + performance + experience at a glance.",
                     ["securemail", "overview"])


# ============================================================== 01 Security
def security():
    P = []
    y = 0
    P.append(row("CI/CD security (last pipeline run)", y))
    y += 1
    P += [
        stat("Gate: code & deps", (0, y, 4, 4), 'devsecops_gate_status{stage="build"}', None, mappings=GATE_MAP),
        stat("Gate: running app (DAST)", (4, y, 4, 4), 'devsecops_gate_status{stage="dast"}', None, mappings=GATE_MAP),
        stat("Critical", (8, y, 3, 4), 'sum(devsecops_findings{severity="critical"})', None,
             thresholds((GREEN, None), (RED, 1))),
        stat("High", (11, y, 3, 4), 'sum(devsecops_findings{severity="high"})', None,
             thresholds((GREEN, None), (ORANGE, 1))),
        stat("Medium (tickets)", (14, y, 3, 4), 'sum(devsecops_findings{severity="medium"})', None,
             thresholds((GREEN, None), (YELLOW, 1))),
        stat("Accepted risks", (17, y, 3, 4), 'sum(devsecops_findings_accepted)', None,
             thresholds((BLUE, None)), desc="Findings covered by a documented, time-limited exception."),
        stat("Last scan", (20, y, 4, 4), 'max(devsecops_gate_last_run_timestamp_seconds) * 1000', "dateTimeFromNow",
             thresholds((BLUE, None)), color_mode="none"),
    ]
    y += 4
    P += [
        bargauge("Findings by scanner and severity", (0, y, 10, 9), [
            tgt('devsecops_findings > 0', "{{tool}} · {{severity}}", instant=True)], None,
            thresholds((BLUE, None), (YELLOW, 1), (RED, 5)), minimum=0,
            desc="semgrep = SAST, gitleaks = secrets, trivy-fs = dependencies (SCA), trivy-image = container, zap = DAST."),
        ts("Findings over time", (10, y, 14, 9), [
            tgt('sum by (severity) (devsecops_findings)', "{{severity}}")], None, stack=True, bars=False, fill=30,
           overrides=[{"matcher": {"id": "byName", "options": s},
                       "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": c}}]}
                      for s, c in (("critical", RED), ("high", ORANGE), ("medium", YELLOW),
                                   ("low", BLUE), ("info", GREY))]),
    ]
    y += 9
    P.append(row("Runtime security (prod)", y))
    y += 1
    P += [
        ts("Login attempts", (0, y, 8, 8), [
            tgt('sum by (result) (rate(webmail_login_attempts_total{env="prod"}[1m])) * 60', "{{result}}")],
           "short", desc="Per minute. 'blocked' = rejected by the rate limiter (HTTP 429).",
           overrides=[{"matcher": {"id": "byName", "options": "failure"},
                       "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": ORANGE}}]},
                      {"matcher": {"id": "byName", "options": "blocked"},
                       "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": RED}}]},
                      {"matcher": {"id": "byName", "options": "success"},
                       "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": GREEN}}]}]),
        ts("Security events", (8, y, 8, 8), [
            tgt('sum by (type) (increase(webmail_security_events_total{env="prod"}[1m]))', "{{type}}")],
           "short", bars=True, fill=80,
           desc="csrf_failure, access_denied (IDOR attempts), rate_limited, invalid_input."),
        bargauge("Top sources of failed logins (15 min)", (16, y, 8, 8), [
            tgt('topk(5, sum by (client_ip) (count_over_time({service="webmail", env="prod"} | json | event="login_failure" [15m])))',
                "{{client_ip}}", instant=True, ds=LOKI)], None,
            thresholds((YELLOW, None), (RED, 10)), minimum=0),
    ]
    P[-1]["datasource"] = LOKI
    y += 8
    P.append(logs("Security event log", (0, y, 24, 10),
                  '{service="webmail"} | json | event=~"login_failure|login_success|rate_limited|access_denied|csrf_failure|logout"'))
    return dashboard("securemail-security", "SecureMail · Security", P,
                     "DevSecOps pipeline results and runtime security signals.",
                     ["securemail", "security"])


# ========================================================== 02 Performance
def performance():
    P = []
    y = 0
    P.append(row("VM (node-exporter)", y))
    y += 1
    P += [
        stat("CPU", (0, y, 4, 4), '100 * (1 - avg(rate(node_cpu_seconds_total{mode="idle"}[1m])))', "percent",
             thresholds((GREEN, None), (YELLOW, 70), (RED, 85)), decimals=0),
        stat("Memory", (4, y, 4, 4), '100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)',
             "percent", thresholds((GREEN, None), (YELLOW, 70), (RED, 85)), decimals=0),
        stat("Disk /", (8, y, 4, 4),
             '100 * (1 - node_filesystem_avail_bytes{mountpoint="/"} / node_filesystem_size_bytes{mountpoint="/"})',
             "percent", thresholds((GREEN, None), (YELLOW, 70), (RED, 85)), decimals=0),
        stat("Load (1 min)", (12, y, 4, 4), 'node_load1', None, thresholds((GREEN, None), (YELLOW, 4), (RED, 6)),
             decimals=2, desc="6 vCPUs: above 6 means CPU saturation."),
        stat("Requests/s", (16, y, 4, 4), 'env:webmail_requests:rate5m{env="prod"}', "reqps",
             thresholds((BLUE, None)), decimals=1),
        stat("k6 virtual users", (20, y, 4, 4), 'max(k6_vus) or vector(0)', None, thresholds((BLUE, None)),
             desc="Simulated users while a load test is running."),
    ]
    y += 4
    P += [
        ts("CPU usage", (0, y, 12, 8), [
            tgt('100 * (1 - avg(rate(node_cpu_seconds_total{mode="idle"}[1m])))', "VM total", "A"),
            tgt('100 * sum by (name) (rate(container_cpu_usage_seconds_total{name=~"webmail-.*|prometheus|loki|grafana|synthetic"}[1m])) / 6',
                "{{name}}", "B")], "percent", min_=0),
        ts("Memory usage", (12, y, 12, 8), [
            tgt('node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes', "VM used", "A"),
            tgt('sum by (name) (container_memory_working_set_bytes{name=~"webmail-.*|prometheus|loki|grafana|synthetic"})',
                "{{name}}", "B")], "bytes", min_=0),
    ]
    y += 8
    P.append(row("Webmail (prod)", y))
    y += 1
    P += [
        ts("Response time", (0, y, 12, 8), [
            tgt('histogram_quantile(0.50, sum by (le) (rate(webmail_http_request_duration_seconds_bucket{env="prod",route!~"/metrics|/healthz"}[1m])))', "p50", "A"),
            tgt('histogram_quantile(0.95, sum by (le) (rate(webmail_http_request_duration_seconds_bucket{env="prod",route!~"/metrics|/healthz"}[1m])))', "p95", "B"),
            tgt('histogram_quantile(0.99, sum by (le) (rate(webmail_http_request_duration_seconds_bucket{env="prod",route!~"/metrics|/healthz"}[1m])))', "p99", "C"),
        ], "s", fill=0, min_=0),
        ts("Requests per route", (12, y, 12, 8), [
            tgt('sum by (route) (rate(webmail_http_requests_total{env="prod",route!~"/metrics|/healthz"}[1m]))', "{{route}}")],
           "reqps", stack=True, fill=40),
    ]
    y += 8
    P += [
        ts("p95 by route", (0, y, 12, 8), [
            tgt('histogram_quantile(0.95, sum by (le, route) (rate(webmail_http_request_duration_seconds_bucket{env="prod",route!~"/metrics|/healthz|/static/<path:filename>"}[2m])))',
                "{{route}}")], "s", fill=0, min_=0),
        ts("Errors and saturation", (12, y, 12, 8), [
            tgt('sum by (status) (rate(webmail_http_requests_total{env="prod",status=~"4..|5.."}[1m]))', "HTTP {{status}}", "A"),
            tgt('sum(webmail_http_requests_in_progress{env="prod"})', "in progress", "B"),
        ], "short"),
    ]
    y += 8
    P.append(row("Load test (k6)", y))
    y += 1
    P += [
        ts("k6 throughput and users", (0, y, 12, 8), [
            tgt('sum(rate(k6_http_reqs_total[30s]))', "requests/s", "A"),
            tgt('max(k6_vus)', "virtual users", "B")], "short",
           desc="Sent by k6 through Prometheus remote-write while loadtest/run.sh is running."),
        ts("k6 response time (client side)", (12, y, 12, 8), [
            tgt('max(k6_http_req_duration_p95)', "p95", "A"),
            tgt('max(k6_http_req_duration_avg)', "average", "B"),
            tgt('max(k6_http_req_failed_rate)', "failed ratio", "C")], "s", fill=0),
    ]
    return dashboard("securemail-performance", "SecureMail · Performance & infrastructure", P,
                     "VM, containers and webmail performance, including load tests.",
                     ["securemail", "performance"])


# =========================================================== 03 Experience
def experience():
    P = []
    y = 0
    P.append(row("Synthetic monitoring (robot browser, every minute)", y))
    y += 1
    P += [
        stat("Journey status", (0, y, 4, 4), 'max(synthetic_check_success)', None, mappings=UPDOWN_MAP),
        stat("Success (1 h)", (4, y, 4, 4), 'env:synthetic_success:ratio_1h', "percentunit",
             thresholds((RED, None), (YELLOW, 0.95), (GREEN, 0.99)), decimals=1),
        stat("Journey duration", (8, y, 4, 4), 'max(synthetic_check_duration_seconds)', "s",
             thresholds((GREEN, None), (YELLOW, 5), (RED, 10)), decimals=2),
        stat("Last success", (12, y, 4, 4), 'max(synthetic_check_last_success_timestamp_seconds) * 1000',
             "dateTimeFromNow", thresholds((BLUE, None)), color_mode="none"),
        stat("Runs / failures", (16, y, 4, 4),
             'sum(synthetic_check_failures_total)', None, thresholds((GREEN, None), (RED, 1)),
             desc="Total failed runs since the checker started."),
        stat("Availability SLO (24 h)", (20, y, 4, 4), 'env:webmail_availability:ratio_24h{env="prod"}', "percentunit",
             thresholds((RED, None), (YELLOW, 0.99), (GREEN, 0.995)), decimals=3, desc="Target 99.5%."),
    ]
    y += 4
    P += [
        ts("Duration of each journey step", (0, y, 14, 8), [
            tgt('max by (step) (synthetic_step_duration_seconds)', "{{step}}")], "s", stack=True, fill=60,
           desc="Each step fails if it breaks OR exceeds its time budget (course L6)."),
        ts("Journey result", (14, y, 10, 8), [
            tgt('max(synthetic_check_success)', "success (1) / failure (0)")], None, bars=True, fill=80,
           min_=0, max_=1),
    ]
    y += 8
    P.append(row("Real User Monitoring (browsers of real visitors)", y))
    y += 1
    cwv = lambda m: f'histogram_quantile(0.75, sum by (le) (rate({m}_bucket[15m])))'
    P += [
        stat("LCP p75", (0, y, 4, 4), cwv("webmail_rum_lcp_seconds"), "s",
             thresholds((GREEN, None), (YELLOW, 2.5), (RED, 4)), decimals=2,
             desc="Largest Contentful Paint. Good < 2.5 s, poor > 4 s."),
        stat("INP p75", (4, y, 4, 4), cwv("webmail_rum_inp_seconds"), "s",
             thresholds((GREEN, None), (YELLOW, 0.2), (RED, 0.5)), decimals=3,
             desc="Interaction to Next Paint. Good < 200 ms, poor > 500 ms."),
        stat("CLS p75", (8, y, 4, 4), cwv("webmail_rum_cls"), None,
             thresholds((GREEN, None), (YELLOW, 0.1), (RED, 0.25)), decimals=3,
             desc="Cumulative Layout Shift. Good < 0.1, poor > 0.25."),
        stat("TTFB p75", (12, y, 4, 4),
             'histogram_quantile(0.75, sum by (le) (rate(webmail_rum_navigation_seconds_bucket{phase="ttfb"}[15m])))',
             "s", thresholds((GREEN, None), (YELLOW, 0.8), (RED, 1.8)), decimals=3),
        stat("Apdex (server)", (16, y, 4, 4), 'env:webmail_apdex:5m{env="prod"}', None,
             thresholds((RED, None), (YELLOW, 0.85), (GREEN, 0.94)), decimals=2),
        stat("Real page views (1 h)", (20, y, 4, 4), 'sum(increase(webmail_rum_beacons_total{env="prod"}[1h]))',
             None, thresholds((BLUE, None)), decimals=0),
    ]
    y += 4
    P += [
        bargauge("Navigation timing p75 (all pages)", (0, y, 10, 8), [
            tgt('histogram_quantile(0.75, sum by (le, phase) (rate(webmail_rum_navigation_seconds_bucket[15m])))',
                "{{phase}}", instant=True)], "s", thresholds((GREEN, None), (YELLOW, 1), (RED, 2.5)), minimum=0,
            desc="dns / tcp / ttfb, then DOM interactive / complete and full load, from the Navigation Timing API."),
        ts("Page load p75 by page", (10, y, 14, 8), [
            tgt('histogram_quantile(0.75, sum by (le, page) (rate(webmail_rum_navigation_seconds_bucket{phase="load"}[5m])))',
                "{{page}}")], "s", fill=0),
    ]
    y += 8
    P.append(logs("Slow resources reported by browsers (Resource Timing)", (0, y, 24, 7),
                  '{service="webmail"} | json | event="rum_slow_resources"'))
    return dashboard("securemail-experience", "SecureMail · User experience", P,
                     "Synthetic user journeys and Real User Monitoring (Core Web Vitals).",
                     ["securemail", "experience"])


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for name, fn in (("00-overview", overview), ("01-security", security),
                     ("02-performance", performance), ("03-experience", experience)):
        path = OUT / f"{name}.json"
        path.write_text(json.dumps(fn(), indent=2) + "\n")
        print("wrote", path.relative_to(OUT.parent.parent.parent))


if __name__ == "__main__":
    main()
