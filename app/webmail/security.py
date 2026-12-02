"""Application-level security controls (courses L3 and L4).

* CSRF: synchronizer token pattern - a random token stored in the session and
  required in every state-changing (POST) form.
* Session: HttpOnly + SameSite cookies, session cleared at login (anti-fixation),
  idle lifetime.
* Rate limiting on login: sliding window per client IP, answers 429 + Retry-After.
* Security headers: CSP, nosniff, frame-ancestors, no-store on private pages.
"""
import functools
import secrets
import threading
import time
from collections import defaultdict, deque

from flask import abort, current_app, redirect, request, session, url_for

from .observability import SECURITY_EVENTS, event

CSRF_FIELD = "csrf_token"


# ------------------------------------------------------------------------- CSRF
def csrf_token():
    token = session.get(CSRF_FIELD)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_FIELD] = token
    return token


def check_csrf():
    expected = session.get(CSRF_FIELD)
    received = request.form.get(CSRF_FIELD, "")
    if not expected or not secrets.compare_digest(expected, received):
        SECURITY_EVENTS.labels("csrf_failure").inc()
        event("csrf_failure", level=30)
        abort(400, description="Invalid or missing CSRF token.")


# ---------------------------------------------------------------------- session
def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)

    return wrapped


def current_user():
    return session.get("user")


def start_session(username):
    """Anti session-fixation: wipe everything from the anonymous session first."""
    session.clear()
    session.permanent = True
    session["user"] = username
    session[CSRF_FIELD] = secrets.token_urlsafe(32)


# ----------------------------------------------------------------- rate limiting
class SlidingWindowLimiter:
    """Counts failed attempts per key inside a sliding time window."""

    def __init__(self, max_failures, window_seconds):
        self.max_failures = max_failures
        self.window = window_seconds
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key, now):
        hits = self._hits[key]
        while hits and now - hits[0] > self.window:
            hits.popleft()
        return hits

    def retry_after(self, key):
        """Seconds to wait if the key is blocked, else 0."""
        now = time.time()
        with self._lock:
            hits = self._prune(key, now)
            if len(hits) >= self.max_failures:
                return max(1, int(self.window - (now - hits[0])) + 1)
            return 0

    def add_failure(self, key):
        now = time.time()
        with self._lock:
            self._prune(key, now).append(now)

    def reset(self, key):
        with self._lock:
            self._hits.pop(key, None)


def login_limiter():
    return current_app.extensions["login_limiter"]


def rate_limited_response(retry_after):
    SECURITY_EVENTS.labels("rate_limited").inc()
    event("rate_limited", level=30, retry_after=retry_after)
    return (
        "Too many failed login attempts. Try again later.\n",
        429,
        {"Retry-After": str(retry_after), "Content-Type": "text/plain; charset=utf-8"},
    )


# ---------------------------------------------------------------------- headers
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "object-src 'none'"
)


def set_security_headers(response):
    response.headers["Content-Security-Policy"] = CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    if request.endpoint != "static":
        # Private mailbox pages must never be stored by browsers or proxies.
        response.headers["Cache-Control"] = "no-store"
    response.headers.pop("Server", None)
    return response
