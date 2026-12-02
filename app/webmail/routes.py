"""HTTP routes of the webmail."""
import logging
import math
import re

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from . import db, mailer
from .observability import (
    EMAILS_SENT,
    LOGIN_ATTEMPTS,
    RUM_BEACONS,
    RUM_CLS,
    RUM_INP,
    RUM_LCP,
    RUM_NAV,
    SECURITY_EVENTS,
    event,
    is_synthetic_traffic,
    tracer,
)
from .security import (
    check_csrf,
    current_user,
    login_limiter,
    login_required,
    rate_limited_response,
    start_session,
)

bp = Blueprint("main", __name__)

# Allow-list validation (course L3): usernames are short, simple identifiers.
USERNAME_RE = re.compile(r"^[a-z0-9_.-]{1,32}$")
MAX_SUBJECT = 200
MAX_BODY = 10_000
MAX_SEARCH = 100
RUM_PAGES = {"login", "inbox", "sent", "message", "compose", "search", "other"}
RUM_PHASES = {"dns", "tcp", "ttfb", "dom_interactive", "dom_complete", "load"}


@bp.route("/healthz")
def healthz():
    try:
        db.get_db().execute("SELECT 1").fetchone()
    except Exception:  # pragma: no cover - reported as unhealthy
        return jsonify(status="error"), 503
    return jsonify(status="ok", env=current_app.config["APP_ENV"],
                   version=current_app.config["VERSION"])


@bp.route("/")
def index():
    return redirect(url_for("main.inbox" if current_user() else "main.login"))


# --------------------------------------------------------------------- auth
@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", page="login")

    check_csrf()
    client = request.remote_addr or "unknown"
    wait = login_limiter().retry_after(client)
    if wait:
        LOGIN_ATTEMPTS.labels("blocked").inc()
        return rate_limited_response(wait)

    username = request.form.get("username", "").strip().lower()
    password = request.form.get("password", "")
    if USERNAME_RE.match(username) and db.verify_user(username, password):
        login_limiter().reset(client)
        start_session(username)
        LOGIN_ATTEMPTS.labels("success").inc()
        event("login_success", user=username)
        return redirect(url_for("main.inbox"))

    login_limiter().add_failure(client)
    LOGIN_ATTEMPTS.labels("failure").inc()
    # Log the attempted username only if it is syntactically valid (avoid log injection).
    event("login_failure", level=logging.WARNING,
          user=username if USERNAME_RE.match(username) else "<invalid>")
    flash("Invalid username or password.", "error")
    return render_template("login.html", page="login"), 401


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    check_csrf()
    event("logout", user=current_user())
    from flask import session

    session.clear()
    return redirect(url_for("main.login"))


# ----------------------------------------------------------------- mailbox
@bp.route("/inbox")
@login_required
def inbox():
    messages = db.list_messages(current_user(), "inbox")
    return render_template("mailbox.html", page="inbox", folder="Inbox", messages=messages)


@bp.route("/sent")
@login_required
def sent():
    messages = db.list_messages(current_user(), "sent")
    return render_template("mailbox.html", page="sent", folder="Sent", messages=messages)


def _owned_message_or_404(message_id):
    """Object-level authorization (BOLA / IDOR defence, course L4).

    The message id comes from the URL, so it is attacker-controlled. We return 404
    (not 403) when the message belongs to someone else, so ids cannot be enumerated.
    """
    message = db.get_message(message_id)
    if message is None or message["owner"] != current_user():
        if message is not None:
            SECURITY_EVENTS.labels("access_denied").inc()
            event("access_denied", level=logging.WARNING, user=current_user(),
                  object_type="message")
        abort(404)
    return message


@bp.route("/message/<int:message_id>")
@login_required
def message(message_id):
    msg = _owned_message_or_404(message_id)
    if not msg["is_read"]:
        db.mark_read(message_id)
    return render_template("message.html", page="message", msg=msg)


@bp.route("/message/<int:message_id>/delete", methods=["POST"])
@login_required
def delete(message_id):
    check_csrf()
    _owned_message_or_404(message_id)
    db.delete_message(message_id)
    event("message_deleted", user=current_user())
    flash("Message deleted.", "info")
    return redirect(url_for("main.inbox"))


@bp.route("/compose", methods=["GET", "POST"])
@login_required
def compose():
    if request.method == "GET":
        return render_template("compose.html", page="compose", form={})

    check_csrf()
    recipient = request.form.get("to", "").strip().lower()
    recipient = recipient.split("@", 1)[0]  # accept "bob" or "bob@domain"
    subject = request.form.get("subject", "").strip()
    body = request.form.get("body", "")
    errors = []
    if not USERNAME_RE.match(recipient) or not db.user_exists(recipient):
        errors.append("Unknown recipient.")
    if not subject or len(subject) > MAX_SUBJECT:
        errors.append(f"Subject is required (max {MAX_SUBJECT} characters).")
    if len(body) > MAX_BODY:
        errors.append(f"Message is too long (max {MAX_BODY} characters).")
    if errors:
        SECURITY_EVENTS.labels("invalid_input").inc()
        for e in errors:
            flash(e, "error")
        return render_template("compose.html", page="compose", form=request.form), 400

    synthetic = is_synthetic_traffic()
    with tracer().start_as_current_span("deliver_email") as span:
        span.set_attribute("mail.synthetic", synthetic)
        db.store_message(current_user(), recipient, subject, body)
        if not synthetic:
            # Robots test the webmail itself; they do not flood the real MTA.
            # SMTP availability is covered separately by the blackbox TCP probe.
            with tracer().start_as_current_span("smtp_relay"):
                mailer.relay(current_user(), recipient, subject, body)
    EMAILS_SENT.inc()
    event("email_sent", user=current_user(), to=recipient)
    flash("Message sent.", "info")
    return redirect(url_for("main.sent"))


@bp.route("/search")
@login_required
def search():
    q = request.args.get("q", "").strip()
    results = []
    if q:
        if len(q) > MAX_SEARCH:
            flash(f"Search term too long (max {MAX_SEARCH} characters).", "error")
        else:
            results = db.search_messages(current_user(), q)
    return render_template("search.html", page="search", q=q, results=results)


# --------------------------------------------------------- Real User Monitoring
def _num(value, upper):
    """Accept only finite, non-negative numbers below a sane upper bound."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0 or value > upper:
        return None
    return float(value)


@bp.route("/rum", methods=["POST"])
def rum():
    """Receives the browser beacon sent by static/rum.js.

    Synthetic robots identify themselves (header / User-Agent) and are excluded,
    so RUM only reflects real users (course L6: RUM vs synthetic).
    """
    if is_synthetic_traffic():
        return ("", 204)
    data = request.get_json(silent=True, force=True)
    if not isinstance(data, dict) or request.content_length and request.content_length > 8192:
        return ("", 400)
    page = data.get("page") if data.get("page") in RUM_PAGES else "other"
    RUM_BEACONS.labels(page).inc()
    nav = data.get("nav") if isinstance(data.get("nav"), dict) else {}
    for phase in RUM_PHASES:
        v = _num(nav.get(phase), 120_000)
        if v is not None:
            RUM_NAV.labels(page, phase).observe(v / 1000.0)
    lcp = _num(data.get("lcp"), 120_000)
    if lcp is not None:
        RUM_LCP.labels(page).observe(lcp / 1000.0)
    inp = _num(data.get("inp"), 60_000)
    if inp is not None:
        RUM_INP.labels(page).observe(inp / 1000.0)
    cls = _num(data.get("cls"), 100)
    if cls is not None:
        RUM_CLS.labels(page).observe(cls)
    # Slow resources (Resource Timing) go to the logs, not to metric labels:
    # URLs would explode label cardinality (course L4).
    slow = data.get("slow_resources")
    if isinstance(slow, list):
        clean = []
        for item in slow[:3]:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                d = _num(item.get("duration"), 120_000)
                if d is not None:
                    clean.append({"name": item["name"][:200], "duration_ms": round(d)})
        if clean:
            event("rum_slow_resources", page=page, resources=clean)
    return ("", 204)
