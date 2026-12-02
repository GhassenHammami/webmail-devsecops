"""SQLite storage for users and messages.

Every query in this module uses parameterised statements ("?" placeholders):
user input is always passed as data, never concatenated into SQL text.
This is the primary defence against SQL injection (course L3, "Paramétrisation").
"""
import sqlite3
import time

from flask import current_app, g
from werkzeug.security import check_password_hash, generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,          -- whose mailbox this copy lives in
    folder TEXT NOT NULL,         -- 'inbox' or 'sent'
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at REAL NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_messages_owner ON messages(owner, folder, created_at);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DB_PATH"], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")  # setup, not traced
    return g.db


def _query(sql, params=(), db=None):
    """Run one parameterised statement through a cursor.

    Queries go through cursor.execute() rather than the sqlite3-only shortcut
    connection.execute(): OpenTelemetry's SQLite instrumentation traces DB-API
    cursors, so each query then shows up as its own span in Tempo.
    """
    cur = (db or get_db()).cursor()
    cur.execute(sql, params)
    return cur


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(app):
    with app.app_context():
        db = get_db()
        db.executescript(SCHEMA)
        for username, password in app.config["SEED_USERS"].items():
            exists = db.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone()
            if exists:
                db.execute(
                    "UPDATE users SET password_hash = ? WHERE username = ?",
                    (generate_password_hash(password), username),
                )
            else:
                db.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, generate_password_hash(password)),
                )
                _welcome(db, username, app.config["MAIL_DOMAIN"])
        db.commit()
        close_db()


def _welcome(db, username, domain):
    now = time.time()
    db.execute(
        "INSERT INTO messages (owner, folder, sender, recipient, subject, body, created_at)"
        " VALUES (?, 'inbox', ?, ?, ?, ?, ?)",
        (
            username,
            f"admin@{domain}",
            f"{username}@{domain}",
            "Welcome to SecureMail",
            "Your mailbox is ready. This message was created when your account was provisioned.",
            now,
        ),
    )


def verify_user(username, password):
    row = _query(
        "SELECT password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()
    if row is None:
        # Hash anyway so response time does not reveal whether the user exists.
        check_password_hash(generate_password_hash("dummy"), password)
        return False
    return check_password_hash(row["password_hash"], password)


def user_exists(username):
    return (
        _query("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
        is not None
    )


def list_messages(owner, folder, limit=50):
    return _query(
        "SELECT id, sender, recipient, subject, substr(body, 1, 140) AS snippet,"
        " created_at, is_read FROM messages"
        " WHERE owner = ? AND folder = ? ORDER BY created_at DESC LIMIT ?",
        (owner, folder, limit),
    ).fetchall()


def unread_count(owner):
    return _query(
        "SELECT COUNT(*) FROM messages WHERE owner = ? AND folder = 'inbox' AND is_read = 0",
        (owner,),
    ).fetchone()[0]


def get_message(message_id):
    return _query(
        "SELECT * FROM messages WHERE id = ?", (message_id,)
    ).fetchone()


def mark_read(message_id):
    db = get_db()
    _query("UPDATE messages SET is_read = 1 WHERE id = ?", (message_id,))
    db.commit()


def delete_message(message_id):
    db = get_db()
    _query("DELETE FROM messages WHERE id = ?", (message_id,))
    db.commit()


def store_message(sender, recipient, subject, body):
    """Deliver locally: one copy in the recipient's inbox, one in the sender's sent folder."""
    db = get_db()
    now = time.time()
    domain = current_app.config["MAIL_DOMAIN"]
    params = (f"{sender}@{domain}", f"{recipient}@{domain}", subject, body, now)
    _query(
        "INSERT INTO messages (owner, folder, sender, recipient, subject, body, created_at)"
        " VALUES (?, 'inbox', ?, ?, ?, ?, ?)",
        (recipient, *params),
    )
    _query(
        "INSERT INTO messages (owner, folder, sender, recipient, subject, body, created_at)"
        " VALUES (?, 'sent', ?, ?, ?, ?, ?)",
        (sender, *params),
    )
    db.commit()


def search_messages(owner, term, limit=50):
    """Search the user's own mailbox.

    SECURE VERSION: the search term is a bound parameter. LIKE wildcards typed by
    the user are escaped so they are treated as literal characters.
    """
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    pattern = f"%{escaped}%"
    return _query(
        "SELECT id, folder, sender, recipient, subject, substr(body, 1, 140) AS snippet,"
        " created_at, is_read FROM messages"
        " WHERE owner = ? AND (subject LIKE ? ESCAPE '\\' OR body LIKE ? ESCAPE '\\')"
        " ORDER BY created_at DESC LIMIT ?",
        (owner, pattern, pattern, limit),
    ).fetchall()
