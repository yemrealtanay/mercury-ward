"""The e-mails of the public check (plain text, Django's e-mail backend).

* :func:`confirmation_message`: the double opt-in link. It contains no text
  from the form except the hostname (which must resolve to a public site), so
  the form cannot be used to send someone else a message of one's choosing.
* :func:`report_message`: the result with the rule-based summary in the body
  and the combined business and technical PDFs attached.
* :func:`nothing_ran_message`: "we could not check your website".
* :func:`lead_notice_message`: the short notice to ``PUBLIC_LEADS_NOTIFY_EMAIL``
  (name, company, e-mail, hostname, traffic light; never a report).

The sender is ``DEFAULT_FROM_EMAIL`` (``MAIL_FROM``). Every link is built by
:func:`apps.public.links.own_link`.
"""

from __future__ import annotations

from typing import Dict, Iterable, Optional, Tuple

from django.conf import settings
from django.core.mail import EmailMessage
from django.template.loader import render_to_string

from reports.business import DISCLAIMER, LIGHTS

from .links import own_link
from .scope import confirm_scope_sentence
from .tokens import confirmation_hours

LIGHT_LABELS = {"red": "Red", "amber": "Amber", "green": "Green", "": "Not checked"}


def _message(subject: str, template: str, context: Dict, to: str,
             attachments: Iterable[Tuple[str, bytes, str]] = ()) -> EmailMessage:
    message = EmailMessage(
        subject=subject,
        body=render_to_string(template, context),
        from_email=settings.DEFAULT_FROM_EMAIL,
        to=[to],
    )
    for name, content, mimetype in attachments:
        message.attach(name, content, mimetype)
    return message


def _first_name(full_name: str) -> str:
    parts = (full_name or "").split()
    return parts[0] if parts else ""


def _common(req) -> Dict:
    return {
        "hostname": req.hostname,
        "privacy_url": own_link("/privacy/"),
        "check_url": own_link("/check/"),
    }


def confirmation_message(req, token: str) -> EmailMessage:
    context = {**_common(req), "confirm_url": own_link(f"/check/confirm/{token}/"),
               "hours": confirmation_hours(),
               "scope_sentence": confirm_scope_sentence(),
               "retention_days": getattr(settings, "PUBLIC_UNCONFIRMED_RETENTION_DAYS", 7)}
    return _message(f"Please confirm your website check of {req.hostname} (Mercury Ward)",
                    "public/email/confirm.txt", context, req.email)


def attachment_names(hostname: str) -> Tuple[str, str]:
    return (f"mercury-ward-{hostname}-business-report.pdf",
            f"mercury-ward-{hostname}-technical-report.pdf")


def report_message(req, summary: Dict, business_pdf: bytes, technical_pdf: bytes,
                   coverage: Dict, free_check: Optional[Dict] = None) -> EmailMessage:
    """``coverage`` is :func:`reports.combined.plain_coverage` of the scans:
    the e-mail gives no check counts, only, when some checks could not run,
    how many. ``free_check`` (:func:`apps.public.scope.free_check_context`)
    names the three areas checked, what the full check also looks at and
    the offer of the full check; without it the limits sentence is shown."""
    business_name, technical_name = attachment_names(req.hostname)
    light = summary["light"]
    context = {
        **_common(req),
        "first_name": _first_name(req.full_name),
        "light_label": LIGHT_LABELS.get(light, light),
        "light_headline": LIGHTS[light]["headline"],
        "summary": summary,
        "coverage": coverage,
        "free_check": free_check,
        "business_name": business_name,
        "technical_name": technical_name,
        "disclaimer": DISCLAIMER,
    }
    return _message(f"Your website check of {req.hostname} (Mercury Ward)",
                    "public/email/report.txt", context, req.email,
                    attachments=[(business_name, business_pdf, "application/pdf"),
                                 (technical_name, technical_pdf, "application/pdf")])


def nothing_ran_message(req) -> EmailMessage:
    context = {**_common(req), "first_name": _first_name(req.full_name)}
    return _message(f"We could not check {req.hostname} (Mercury Ward)",
                    "public/email/nothing_ran.txt", context, req.email)


def lead_notice_message(lead, to: str) -> EmailMessage:
    context = {"lead": lead, "light_label": LIGHT_LABELS.get(lead.light, lead.light)}
    return _message(f"New Mercury Ward contact: {lead.hostname}",
                    "public/email/lead_notice.txt", context, to)
