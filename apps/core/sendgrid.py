"""Django e-mail backend for SendGrid's v3 Mail Send HTTP API.

Railway blocks SMTP on its Free, Trial and Hobby plans
(https://docs.railway.com/networking/outbound-networking), so production
mail goes over HTTPS. One ``POST`` per message to
``settings.SENDGRID_API_URL`` (default ``https://api.sendgrid.com/v3/mail/send``)
with ``Authorization: Bearer <SENDGRID_API_KEY>``; SendGrid answers ``202``
when it accepted the message
(https://www.twilio.com/docs/sendgrid/api-reference/mail-send/mail-send).
The sender (``DEFAULT_FROM_EMAIL`` / ``MAIL_FROM``) must be a verified
sender in the SendGrid account.

Kept small on purpose: plain-text and HTML bodies, To/Cc/Bcc, Reply-To and
file attachments, which is everything Mercury Ward sends. Click, open and
subscription tracking are switched off in every message
(``tracking_settings``). No new dependency:
``requests`` is already pinned.

This is not a scanner, so ``scanners.netguard`` does not apply: the only
host contacted is the fixed API URL from the settings, redirects are not
followed and TLS is verified. Nothing is logged here; errors name the HTTP
status and SendGrid's error messages, never the API key or the message.
"""

from __future__ import annotations

import base64
import mimetypes
from email.utils import getaddresses, parseaddr
from typing import Dict, List, Optional

import requests
from django.conf import settings
from django.core.mail.backends.base import BaseEmailBackend

TIMEOUT_SECONDS = 15
MAX_ERROR_MESSAGES = 3


class SendGridError(Exception):
    """SendGrid did not accept a message."""


def _address(value: str) -> Optional[Dict[str, str]]:
    name, email = parseaddr(value or "")
    if not email or "@" not in email:
        return None
    entry = {"email": email}
    if name:
        entry["name"] = name
    return entry


def _addresses(values) -> List[Dict[str, str]]:
    result = []
    for name, email in getaddresses(list(values or [])):
        if email and "@" in email:
            result.append({"email": email, **({"name": name} if name else {})})
    return result


def _attachment(item) -> Dict[str, str]:
    # Django keeps attachments as (filename, content, mimetype) tuples or as
    # MIMEBase objects; only the tuple form is used by this project.
    if not isinstance(item, tuple):
        filename = item.get_filename() or "attachment"
        content = item.get_payload(decode=True) or b""
        mimetype = item.get_content_type()
    else:
        filename, content, mimetype = item
    if isinstance(content, str):
        content = content.encode("utf-8")
    mimetype = mimetype or mimetypes.guess_type(filename or "")[0] or "application/octet-stream"
    return {
        "content": base64.b64encode(content).decode("ascii"),
        "filename": filename or "attachment",
        "type": mimetype,
        "disposition": "attachment",
    }


def tracking_settings() -> Dict:
    """SendGrid tracking switched off for every message, whatever the account says.

    With click tracking SendGrid rewrites links to go through sendgrid.net, so
    one-time confirmation links (and their keys) would pass through SendGrid and
    recipients could be followed without their consent. Open tracking adds a
    tracking pixel, subscription tracking an unsubscribe footer. None of that
    is wanted in Mercury Ward's e-mails.
    """
    return {
        "click_tracking": {"enable": False, "enable_text": False},
        "open_tracking": {"enable": False},
        "subscription_tracking": {"enable": False},
    }


def build_payload(message) -> Dict:
    """The JSON body of the Mail Send request for one Django ``EmailMessage``."""
    sender = _address(message.from_email or settings.DEFAULT_FROM_EMAIL)
    if sender is None:
        raise SendGridError("the sender address (MAIL_FROM) is missing or invalid")
    to = _addresses(message.to)
    cc = _addresses(message.cc)
    bcc = _addresses(message.bcc)
    if not (to or cc or bcc):
        raise SendGridError("the message has no recipient")
    personalization: Dict = {"to": to or cc[:1] or bcc[:1]}
    if cc and to:
        personalization["cc"] = cc
    if bcc and (to or cc):
        personalization["bcc"] = [b for b in bcc if b not in personalization["to"]]
        if not personalization["bcc"]:
            del personalization["bcc"]

    body_type = "text/html" if getattr(message, "content_subtype", "plain") == "html" else "text/plain"
    content = [{"type": body_type, "value": message.body or " "}]
    for alt_content, alt_type in getattr(message, "alternatives", None) or []:
        if alt_type == "text/html" and body_type == "text/plain":
            content.append({"type": "text/html", "value": alt_content})

    payload: Dict = {
        "personalizations": [personalization],
        "from": sender,
        "subject": message.subject or "(no subject)",
        "content": content,
        "tracking_settings": tracking_settings(),
    }
    reply_to = _addresses(message.reply_to)
    if reply_to:
        payload["reply_to"] = reply_to[0]
    if message.attachments:
        payload["attachments"] = [_attachment(a) for a in message.attachments]
    return payload


def _error_text(response) -> str:
    try:
        errors = response.json().get("errors") or []
        messages = [str(e.get("message", ""))[:200] for e in errors[:MAX_ERROR_MESSAGES]
                    if isinstance(e, dict)]
    except (ValueError, AttributeError):
        messages = []
    detail = "; ".join(m for m in messages if m)
    return f"SendGrid answered HTTP {response.status_code}" + (f": {detail}" if detail else "")


class SendGridBackend(BaseEmailBackend):
    """``EMAIL_BACKEND = "apps.core.sendgrid.SendGridBackend"``."""

    def __init__(self, fail_silently=False, api_key=None, api_url=None, **kwargs):
        super().__init__(fail_silently=fail_silently, **kwargs)
        self.api_key = api_key if api_key is not None else getattr(settings, "SENDGRID_API_KEY", "")
        self.api_url = api_url or getattr(settings, "SENDGRID_API_URL",
                                          "https://api.sendgrid.com/v3/mail/send")
        self.session = None

    def open(self):
        if self.session is None:
            self.session = requests.Session()
            self.session.trust_env = False  # no proxy or .netrc from the environment
            return True
        return False

    def close(self):
        if self.session is not None:
            self.session.close()
            self.session = None

    def send_messages(self, email_messages):
        if not email_messages:
            return 0
        opened = self.open()
        sent = 0
        try:
            for message in email_messages:
                try:
                    self._send(message)
                    sent += 1
                except Exception:
                    if not self.fail_silently:
                        raise
        finally:
            if opened:
                self.close()
        return sent

    def _send(self, message):
        if not self.api_key:
            raise SendGridError("SENDGRID_API_KEY is not set")
        if not self.api_url.startswith("https://"):
            raise SendGridError("SENDGRID_API_URL must use https://")
        payload = build_payload(message)
        try:
            response = self.session.post(
                self.api_url, json=payload, timeout=TIMEOUT_SECONDS, allow_redirects=False,
                headers={"Authorization": f"Bearer {self.api_key}"},
            )
        except requests.RequestException as exc:
            raise SendGridError(f"SendGrid could not be reached ({type(exc).__name__})") from None
        if response.status_code != 202:
            raise SendGridError(_error_text(response))
