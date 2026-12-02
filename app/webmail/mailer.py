"""Outbound relay: every sent email is also submitted over SMTP to the MTA (Mailpit).

The webmail plays the role of the MUA/MSA client (course L6). Mailpit catches the
messages so their real SMTP headers (Received, Message-ID...) can be inspected.
"""
import smtplib
from email.message import EmailMessage
from email.utils import make_msgid

from flask import current_app

from .observability import SMTP_ERRORS, event


def relay(sender, recipient, subject, body):
    host = current_app.config["SMTP_HOST"]
    if not host:
        return
    domain = current_app.config["MAIL_DOMAIN"]
    msg = EmailMessage()
    msg["From"] = f"{sender}@{domain}"
    msg["To"] = f"{recipient}@{domain}"
    msg["Subject"] = subject
    msg["Message-ID"] = make_msgid(domain=domain)
    msg["X-Mailer"] = "SecureMail webmail"
    msg.set_content(body)
    try:
        with smtplib.SMTP(host, current_app.config["SMTP_PORT"], timeout=5) as smtp:
            smtp.send_message(msg)
    except (OSError, smtplib.SMTPException) as exc:
        SMTP_ERRORS.inc()
        event("smtp_relay_failed", level=30, error=type(exc).__name__)
