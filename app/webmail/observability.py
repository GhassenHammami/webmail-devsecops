"""Telemetry for the webmail: metrics (Prometheus), logs (JSON), traces (OpenTelemetry).

Metric types follow course L2:
  * Counter   - only goes up (requests, logins, emails, security events)
  * Gauge     - goes up and down (requests in progress, build info)
  * Histogram - observations counted into buckets (latency, RUM timings)
Labels are kept low-cardinality (method, route template, status, env):
never user names, message ids or raw URLs.
"""
import json
import logging
import os
import sys
import time

from flask import Response, g, request
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

# Buckets include 0.3 s and 1.2 s so that Apdex (T = 0.3 s, 4T = 1.2 s) can be
# computed exactly from the histogram.
LATENCY_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.2, 0.3, 0.5, 0.8, 1.2, 2.5, 5.0)
RUM_BUCKETS = (0.05, 0.1, 0.2, 0.3, 0.5, 0.8, 1.2, 1.8, 2.5, 4.0, 6.0, 10.0)

HTTP_REQUESTS = Counter(
    "webmail_http_requests_total",
    "HTTP requests handled",
    ["method", "route", "status"],
)
HTTP_LATENCY = Histogram(
    "webmail_http_request_duration_seconds",
    "Server-side request duration",
    ["method", "route"],
    buckets=LATENCY_BUCKETS,
)
IN_PROGRESS = Gauge("webmail_http_requests_in_progress", "Requests currently being served")
LOGIN_ATTEMPTS = Counter(
    "webmail_login_attempts_total", "Login attempts", ["result"]  # success|failure|blocked
)
EMAILS_SENT = Counter("webmail_emails_sent_total", "Emails sent through the webmail")
SMTP_ERRORS = Counter("webmail_smtp_errors_total", "Failures relaying mail to the MTA")
SECURITY_EVENTS = Counter(
    "webmail_security_events_total",
    "Security-relevant events seen by the application",
    ["type"],  # csrf_failure|access_denied|rate_limited|invalid_input
)
BUILD_INFO = Gauge("webmail_build_info", "Build information", ["version", "env"])

# Create every known label combination at 0 when the app starts. Prometheus cannot
# see the first increment of a series that does not exist yet (no "before" value),
# so increase()/rate() would miss the very first attack. Pre-initialising fixes that.
for _type in ("csrf_failure", "access_denied", "rate_limited", "invalid_input"):
    SECURITY_EVENTS.labels(_type)
for _result in ("success", "failure", "blocked"):
    LOGIN_ATTEMPTS.labels(_result)

# Real User Monitoring (course L6 - RUM): timings reported by real browsers.
RUM_NAV = Histogram(
    "webmail_rum_navigation_seconds",
    "Navigation Timing phases measured in real browsers",
    ["page", "phase"],  # phase: dns|tcp|ttfb|dom_interactive|dom_complete|load
    buckets=RUM_BUCKETS,
)
RUM_LCP = Histogram(
    "webmail_rum_lcp_seconds", "Largest Contentful Paint", ["page"], buckets=RUM_BUCKETS
)
RUM_INP = Histogram(
    "webmail_rum_inp_seconds",
    "Interaction to Next Paint (slowest interaction)",
    ["page"],
    buckets=(0.05, 0.1, 0.2, 0.3, 0.5, 0.8, 1.2, 2.0, 4.0),
)
RUM_CLS = Histogram(
    "webmail_rum_cls", "Cumulative Layout Shift", ["page"], buckets=(0.01, 0.05, 0.1, 0.15, 0.25, 0.5, 1.0)
)
RUM_BEACONS = Counter("webmail_rum_beacons_total", "RUM beacons received", ["page"])


# --------------------------------------------------------------------------- logs
class JsonFormatter(logging.Formatter):
    """Structured JSON logs (course L4): one JSON object per line, easy to parse in Loki."""

    def format(self, record):
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created))
            + f".{int(record.msecs):03d}Z",
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
            "service": "webmail",
            "env": os.environ.get("APP_ENV", "dev"),
        }
        entry.update(getattr(record, "fields", {}))
        trace_id, span_id = _current_trace_ids()
        if trace_id:
            entry["trace_id"] = trace_id
            entry["span_id"] = span_id
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str)


def setup_logging(level="INFO"):
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
    logging.getLogger("werkzeug").setLevel(logging.WARNING)


log = logging.getLogger("webmail")


def event(name, level=logging.INFO, **fields):
    """Log a named application event with structured fields (never secrets)."""
    fields["event"] = name
    try:
        fields.setdefault("client_ip", request.remote_addr)
        fields.setdefault("route", _route())
        if request.headers.get("Synthetic-Monitoring"):
            fields["synthetic"] = True
    except RuntimeError:  # outside a request
        pass
    log.log(level, name, extra={"fields": fields})


def is_synthetic_traffic():
    """True for monitoring robots (Playwright synthetic check, k6 load test).

    They identify themselves with a header or User-Agent (course L6 hygiene rule),
    so they can be excluded from RUM and kept from sending real email.
    """
    if "Synthetic-Monitoring" in request.headers:
        return True
    ua = request.headers.get("User-Agent", "")
    return "SyntheticMonitor" in ua or "k6" in ua


# ------------------------------------------------------------------------- traces
_tracer_ready = False


def _current_trace_ids():
    if not _tracer_ready:
        return None, None
    from opentelemetry import trace

    ctx = trace.get_current_span().get_span_context()
    if not ctx.is_valid:
        return None, None
    return f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"


def setup_tracing(app):
    """Send traces to the OpenTelemetry collector (Grafana Alloy) if configured."""
    global _tracer_ready
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
    if not endpoint:
        return
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.instrumentation.flask import FlaskInstrumentor
    from opentelemetry.instrumentation.sqlite3 import SQLite3Instrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    resource = Resource.create(
        {
            "service.name": "webmail",
            "service.version": app.config["VERSION"],
            "deployment.environment": app.config["APP_ENV"],
        }
    )
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(
        BatchSpanProcessor(OTLPSpanExporter(endpoint=f"{endpoint.rstrip('/')}/v1/traces"))
    )
    trace.set_tracer_provider(provider)
    SQLite3Instrumentor().instrument()
    FlaskInstrumentor().instrument_app(app, excluded_urls="metrics,healthz")
    _tracer_ready = True


def tracer():
    from opentelemetry import trace

    return trace.get_tracer("webmail")


# ------------------------------------------------------------------------ metrics
def _route():
    rule = request.url_rule
    return rule.rule if rule is not None else "unmatched"


def setup_metrics(app):
    BUILD_INFO.labels(version=app.config["VERSION"], env=app.config["APP_ENV"]).set(1)

    @app.before_request
    def _start_timer():
        g._start = time.perf_counter()
        IN_PROGRESS.inc()

    @app.teardown_request
    def _dec(_exc=None):
        if hasattr(g, "_start") and not hasattr(g, "_dec_done"):
            g._dec_done = True
            IN_PROGRESS.dec()

    @app.after_request
    def _record(response):
        if hasattr(g, "_start"):
            route = _route()
            if route not in ("/metrics",):
                elapsed = time.perf_counter() - g._start
                HTTP_LATENCY.labels(request.method, route).observe(elapsed)
                HTTP_REQUESTS.labels(request.method, route, str(response.status_code)).inc()
        return response

    @app.route("/metrics")
    def metrics():
        return Response(generate_latest(), mimetype=CONTENT_TYPE_LATEST)
