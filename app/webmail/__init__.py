"""SecureMail - a deliberately small webmail used as the target of the DevSecOps
and observability platform."""
import os
import secrets
import hashlib
from datetime import datetime, timedelta, timezone

from flask import Flask, render_template

from . import db
from .observability import event, setup_logging, setup_metrics, setup_tracing
from .security import SlidingWindowLimiter, csrf_token, current_user, set_security_headers


def _parse_users(raw):
    """SEED_USERS="alice:pw1,bob:pw2" -> {"alice": "pw1", "bob": "pw2"}"""
    users = {}
    for pair in filter(None, (p.strip() for p in raw.split(","))):
        name, _, password = pair.partition(":")
        if name and password:
            users[name.strip().lower()] = password
    return users


# ---------------------------------------------------------------- template helpers
def _full_time(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%a %d %b %Y, %H:%M UTC")


def _short_time(t):
    """Time for today's mail, day + month otherwise (like most mail clients)."""
    dt = datetime.fromtimestamp(t, timezone.utc)
    now = datetime.now(timezone.utc)
    if dt.date() == now.date():
        return dt.strftime("%H:%M")
    if dt.year == now.year:
        return dt.strftime("%d %b").lstrip("0")
    return dt.strftime("%d/%m/%Y")


def _person(address):
    """'alice@securemail.lab' -> 'alice'"""
    return (address or "").split("@", 1)[0]


def _initial(address):
    name = _person(address)
    return name[:1].upper() or "?"


def _hue(address):
    """Stable avatar colour class (0-5) per person; classes keep the CSP free of inline styles."""
    return hashlib.sha256(_person(address).encode()).digest()[0] % 6


def create_app(overrides=None):
    setup_logging(os.environ.get("LOG_LEVEL", "INFO"))
    app = Flask(__name__)

    secret_key = os.environ.get("SECRET_KEY")
    if not secret_key:
        # No hard-coded fallback key: generate an ephemeral one (sessions reset on restart).
        secret_key = secrets.token_hex(32)
    app.config.update(
        SECRET_KEY=secret_key,
        APP_ENV=os.environ.get("APP_ENV", "dev"),
        VERSION=os.environ.get("APP_VERSION", "dev"),
        DB_PATH=os.environ.get("DB_PATH", "/data/webmail.db"),
        MAIL_DOMAIN=os.environ.get("MAIL_DOMAIN", "securemail.lab"),
        SMTP_HOST=os.environ.get("SMTP_HOST", ""),
        SMTP_PORT=int(os.environ.get("SMTP_PORT", "1025")),
        SEED_USERS=_parse_users(os.environ.get("SEED_USERS", "")),
        LOGIN_MAX_FAILURES=int(os.environ.get("LOGIN_MAX_FAILURES", "5")),
        LOGIN_WINDOW_SECONDS=int(os.environ.get("LOGIN_WINDOW_SECONDS", "300")),
        # Session cookie hardening (course L3).
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # The lab runs over plain HTTP; set to true behind TLS (documented risk).
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false") == "true",
        SESSION_COOKIE_NAME="securemail_session",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        MAX_CONTENT_LENGTH=64 * 1024,
    )
    if overrides:
        app.config.update(overrides)

    app.extensions["login_limiter"] = SlidingWindowLimiter(
        app.config["LOGIN_MAX_FAILURES"], app.config["LOGIN_WINDOW_SECONDS"]
    )

    setup_tracing(app)
    setup_metrics(app)

    from .routes import bp

    app.register_blueprint(bp)
    app.teardown_appcontext(db.close_db)
    app.after_request(set_security_headers)
    app.jinja_env.globals.update(csrf_token=csrf_token, current_user=current_user)
    app.jinja_env.filters.update(ts=_full_time, when=_short_time, initial=_initial,
                                 hue=_hue, person=_person)

    @app.context_processor
    def _mailbox_counts():
        user = current_user()
        return {"unread": db.unread_count(user) if user else 0}

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    def client_error(err):
        return render_template("error.html", code=err.code,
                               message=err.description if err.code == 400 else err.name,
                               page="other"), err.code

    @app.errorhandler(500)
    def server_error(err):
        # Generic message only: details go to the logs, never to the client
        # (OWASP A10:2025 - mishandling of exceptional conditions).
        event("server_error", level=40, error=type(getattr(err, "original_exception", err)).__name__)
        return render_template("error.html", code=500,
                               message="Something went wrong.", page="other"), 500

    db.init_db(app)
    event("startup", version=app.config["VERSION"], app_env=app.config["APP_ENV"])
    return app
