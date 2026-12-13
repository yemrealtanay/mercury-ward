"""What the free public check covers, and what it says it does not.

The public check (``/check/``, no account) runs only the scanners of three
basic areas (:data:`FREE_AREAS`), and shows only SPF and DMARC of the e-mail
checks (:data:`FREE_HIDDEN`). A logged-in user's checks are not affected:
they keep every passive scanner (``apps.web.domains.passive_domain_scanners``).

The reports and the result e-mail of a public check say honestly what was
looked at: the three areas, any part of an area that could not run here, and
in plain words what the full check also looks at (:data:`NOT_COVERED`), so
nothing outside the three areas reads as "checked, all clean". They end with
one calm sentence offering the full check; its contact comes from
``PUBLIC_FULL_CHECK_CONTACT`` (an e-mail address or an ``https://`` link;
without one, or with an invalid one, the sentence has no link).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import URLValidator, validate_email

logger = logging.getLogger("apps.public")


@dataclass(frozen=True)
class Area:
    key: str
    title: str                  # plain, for the reports and the e-mail
    scanners: Tuple[str, ...]   # registered scanner slugs
    #: Said when some of the area's scanners cannot run on this server.
    partial: str


FREE_AREAS: Tuple[Area, ...] = (
    Area("connection", "a secure connection and a valid certificate", ("tls-certificate",),
         "The secure connection check could not run this time."),
    Area("email", "protection against fake e-mails sent in your name", ("email-security",),
         "The check for protection against fake e-mails could not run this time."),
    Area("cookies", "cookies and cookie consent",
         ("cookie-flags", "privacy-consent", "privacy-trackers"),
         "Whether cookies wait for a visitor's consent was not checked this time: that part "
         "needs our test browser, which this service does not run at the moment."),
)

#: Every scanner the free check may start.
FREE_SCANNERS = frozenset(slug for area in FREE_AREAS for slug in area.scanners)

#: Parts of a free scanner that the free check does not show: ``email-security``
#: also checks MTA-STS (and TLS-RPT, if it is ever added), but the free check's
#: e-mail area is SPF and DMARC only. Their findings and their entries in
#: checks run / skipped are left out of the free check's reports, summary and
#: e-mail (``reports.combined.hidden_parts``). The scan itself and every other
#: check (logged-in, monitoring) keep them. ``name`` replaces the scanner's
#: name in those reports, so it does not promise MTA-STS either.
FREE_HIDDEN: Dict[str, Dict[str, Any]] = {
    "email-security": {
        "name": "Email security (SPF, DMARC)",
        "checks": ("mta-sts", "tls-rpt"),
        "codes": ("email-security.mta-sts", "email-security.tls-rpt"),
    },
}

#: What the full check also looks at, in plain words (no scanner names).
NOT_COVERED: Tuple[str, ...] = (
    "the security settings your website sends to visitors' browsers",
    "files and folders on your website that should not be public",
    "software on your website that is out of date",
    "people's names and contact details shown on your website",
    "personal data your website passes to other companies",
    "your privacy notice",
    "forms that send what visitors type without protection",
    "other addresses that belong to your website",
    "secure delivery of your e-mails",
    "more than one page of your website",
)

AREAS_SENTENCE = "This free check looks at three basic things: {areas}."
NOT_COVERED_INTRO = (
    "It does not look at anything else, so this report says nothing about the rest. "
    "The full check also looks at:"
)
CTA = "Want the full check? Contact Iceberg Digital."
#: The scope sentence of the confirmation e-mail, sent before anything is checked.
CONFIRM_SCOPE = (
    "What the check does: it looks at three basic things any visitor can see: {areas}. "
    "Nothing is attacked. It is an automated check, not a penetration test."
)


def _join(items: List[str]) -> str:
    """``a``, ``a and b``, ``a, b, and c``.

    Three or more items get a comma before "and", so an item that itself
    contains "and" ("cookies and cookie consent") is not grouped with the
    one before it.
    """
    if len(items) <= 1:
        return "".join(items)
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return ", ".join(items[:-1]) + ", and " + items[-1]


def areas_text() -> str:
    """The titles of :data:`FREE_AREAS` as one phrase ("a, b, and c")."""
    return _join([area.title for area in FREE_AREAS])


def confirm_scope_sentence() -> str:
    """What the confirmation e-mail says the free check does, from :data:`FREE_AREAS`."""
    return CONFIRM_SCOPE.format(areas=areas_text())


def contact() -> Optional[Dict[str, str]]:
    """``{"href", "text"}`` from ``PUBLIC_FULL_CHECK_CONTACT``, or ``None``.

    An e-mail address gives a ``mailto:`` link, an ``https://`` address a
    link to it. Anything else (``http://``, ``javascript:``, a typo) is
    ignored, so the sentence then shows without a link.
    """
    value = str(getattr(settings, "PUBLIC_FULL_CHECK_CONTACT", "") or "").strip()
    if not value:
        return None
    if value.lower().startswith("https://"):
        try:
            URLValidator(schemes=["https"])(value)
        except ValidationError:
            logger.warning("PUBLIC_FULL_CHECK_CONTACT is not a valid https:// address; ignored")
            return None
        return {"href": value, "text": value}
    if "://" not in value and ":" not in value:
        try:
            validate_email(value)
        except ValidationError:
            pass
        else:
            return {"href": f"mailto:{value}", "text": value}
    logger.warning("PUBLIC_FULL_CHECK_CONTACT must be an e-mail address or an https:// "
                   "address; ignored")
    return None


def free_check_context(started: Iterable[str]) -> Dict[str, Any]:
    """The scope text of one public check, for its reports and e-mail.

    ``started`` are the slugs of the scanners that were started for it. An
    area some of whose scanners were not started (a browser check on the
    browser-free image) gets its ``partial`` sentence.
    """
    started = set(started)
    areas = [{"key": area.key, "title": area.title, "scanners": list(area.scanners)}
             for area in FREE_AREAS]
    partial = [area.partial for area in FREE_AREAS
               if not set(area.scanners) <= started]
    return {
        "areas": areas,
        "areas_sentence": AREAS_SENTENCE.format(areas=areas_text()),
        "partial": partial,
        "not_covered_intro": NOT_COVERED_INTRO,
        "not_covered": list(NOT_COVERED),
        "cta": CTA,
        "contact": contact(),
        "hidden": {slug: {key: value if isinstance(value, str) else list(value)
                          for key, value in parts.items()}
                   for slug, parts in FREE_HIDDEN.items()},
    }
