"""Automated tests, including security regression tests.

Some flaws cannot be found by SAST or DAST (course L5: DAST does not detect
authorisation flaws between users, i.e. IDOR/BOLA). They are covered here instead.
"""
import re

import pytest

from webmail import create_app


@pytest.fixture()
def app(tmp_path):
    import os

    os.environ["SEED_USERS"] = "alice:alice-pass-123,bob:bob-pass-456"
    os.environ.pop("OTEL_EXPORTER_OTLP_ENDPOINT", None)
    return create_app({
        "TESTING": True,
        "DB_PATH": str(tmp_path / "test.db"),
        "SMTP_HOST": "",
        "LOGIN_MAX_FAILURES": 3,
    })


@pytest.fixture()
def client(app):
    return app.test_client()


def csrf(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, user="alice", password="alice-pass-123"):
    token = csrf(client)
    return client.post("/login", data={"username": user, "password": password,
                                       "csrf_token": token})


def send(client, to, subject, body="hello"):
    token = csrf(client, "/compose")
    return client.post("/compose", data={"to": to, "subject": subject, "body": body,
                                         "csrf_token": token})


# ------------------------------------------------------------------ basics
def test_healthz(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json["status"] == "ok"


def test_login_and_inbox(client):
    assert login(client).status_code == 302
    r = client.get("/inbox")
    assert r.status_code == 200 and b"Welcome to SecureMail" in r.data


def test_wrong_password_rejected(client):
    assert login(client, password="nope").status_code == 401
    assert client.get("/inbox").status_code == 302  # still anonymous


def test_send_and_receive(client, app):
    login(client)
    assert send(client, "bob", "Quarterly report").status_code == 302
    bob = app.test_client()
    login(bob, "bob", "bob-pass-456")
    assert b"Quarterly report" in bob.get("/inbox").data


# ------------------------------------------------------- security controls
def test_csrf_required_on_login(client):
    r = client.post("/login", data={"username": "alice", "password": "alice-pass-123"})
    assert r.status_code == 400


def test_csrf_required_on_compose(client):
    login(client)
    r = client.post("/compose", data={"to": "bob", "subject": "x", "body": "y"})
    assert r.status_code == 400


def test_idor_other_users_message_is_404(client, app):
    """BOLA/IDOR: Bob must not read Alice's message by changing the id in the URL."""
    login(client)
    send(client, "bob", "Private to bob")
    eve = app.test_client()
    login(eve, "alice", "alice-pass-123")
    # find a message id owned by bob
    from webmail import db
    with app.app_context():
        bob_msg = db.get_db().execute(
            "SELECT id FROM messages WHERE owner = 'bob' LIMIT 1").fetchone()["id"]
    assert client.get(f"/message/{bob_msg}").status_code == 404
    token = csrf(client, "/inbox")
    assert client.post(f"/message/{bob_msg}/delete",
                       data={"csrf_token": token}).status_code == 404


def test_search_is_not_injectable(client):
    """SQL injection payloads are treated as plain text (parameterised query)."""
    login(client)
    for payload in ["' OR '1'='1", "%' OR 1=1 --", "x'); DROP TABLE messages; --"]:
        r = client.get("/search", query_string={"q": payload})
        assert r.status_code == 200
        assert b"No messages match" in r.data
    assert b"Welcome" in client.get("/inbox").data  # table still there


def test_search_output_is_escaped(client):
    """Reflected XSS: the search term must be HTML-encoded in the response."""
    login(client)
    r = client.get("/search", query_string={"q": "<script>alert(1)</script>"})
    assert b"<script>alert(1)</script>" not in r.data
    assert b"&lt;script&gt;" in r.data


def test_login_rate_limit_returns_429(client):
    for _ in range(3):
        login(client, password="wrong")
    r = login(client, password="wrong")
    assert r.status_code == 429 and "Retry-After" in r.headers


def test_session_fixation_session_regenerated(client):
    client.get("/login")
    with client.session_transaction() as s:
        s["attacker_marker"] = "planted"
    login(client)
    with client.session_transaction() as s:
        assert "attacker_marker" not in s and s["user"] == "alice"


def test_security_headers(client):
    r = client.get("/login")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Cache-Control"] == "no-store"
    cookie = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


# ------------------------------------------------------------ observability
def test_metrics_exposed(client):
    login(client)
    client.get("/inbox")
    body = client.get("/metrics").get_data(as_text=True)
    assert "webmail_http_request_duration_seconds_bucket" in body
    assert 'webmail_login_attempts_total{result="success"}' in body


def test_security_counters_start_at_zero(client):
    # Series must exist before the first attack, or Prometheus misses the first increase.
    body = client.get("/metrics").get_data(as_text=True)
    assert 'webmail_security_events_total{type="access_denied"}' in body
    assert 'webmail_login_attempts_total{result="blocked"}' in body


def test_synthetic_mail_is_not_relayed(client, monkeypatch):
    from webmail import mailer

    relayed = []
    monkeypatch.setattr(mailer, "relay", lambda *a: relayed.append(a))
    login(client)
    token = csrf(client, "/compose")
    form = {"to": "bob", "subject": "probe", "body": "x", "csrf_token": token}
    assert client.post("/compose", data=form,
                       headers={"Synthetic-Monitoring": "true"}).status_code == 302
    assert relayed == []                       # robot: stored, not sent over SMTP
    send(client, "bob", "real mail")
    assert len(relayed) == 1                   # real user: relayed


def test_rum_beacon_accepted_and_synthetic_excluded(client):
    beacon = {"page": "inbox", "nav": {"ttfb": 42, "load": 300}, "lcp": 512, "cls": 0.02}
    assert client.post("/rum", json=beacon).status_code == 204
    client.post("/rum", json=beacon, headers={"Synthetic-Monitoring": "true"})
    body = client.get("/metrics").get_data(as_text=True)
    assert 'webmail_rum_beacons_total{page="inbox"} 1.0' in body


def test_rum_rejects_garbage(client):
    assert client.post("/rum", data="not json").status_code == 400
    r = client.post("/rum", json={"page": "<script>", "nav": {"ttfb": "x"}, "lcp": -5})
    assert r.status_code == 204
    body = client.get("/metrics").get_data(as_text=True)
    assert 'page="<script>"' not in body
