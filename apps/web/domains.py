"""Domain helpers for the web interface (W-02).

* :func:`clean_hostname`: what a user may add (a public, plain hostname).
* :func:`detect_provider`: which DNS provider hosts the zone, from its NS
  records, so the verification panel can show the right guide.
* :func:`start_scan` / :func:`start_quick_check`: start one scanner, or every
  passive one, on a domain through the same policy gate, audit log and queue
  as the API.
* :func:`send_web_person_email`: the "send to my web person" e-mail, to the
  one address the user typed, never to anyone else.

The verification token is never logged, put in a message or stored outside
``DomainVerification``.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import dns.exception
import dns.resolver
from django.conf import settings
from django.core.cache import cache
from django.core.mail import EmailMessage
from django.template.loader import render_to_string

from apps.scans.models import AuditLog, Scan, Target, normalize_hostname
from apps.scans.policy import (
    ScanNotAllowed, assert_scan_allowed, lab_target_hostnames, scanner_available,
)
from apps.scans.tasks import enqueue_scan
from apps.scans.verification import txt_record_name, txt_record_value
from scanners import netguard
from scanners.base import ScannerValidationError
from scanners.registry import scanners

logger = logging.getLogger("apps.web.domains")

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
NS_TIMEOUT = 3.0
NS_CACHE_SECONDS = 3600


class DomainError(ValueError):
    """A hostname the user may not add; the message is shown as it is."""


def clean_hostname(value: str) -> str:
    """Normalised hostname, or :class:`DomainError` with a plain-English reason.

    Accepts ``example.com``, ``Shop.Example.co.uk.`` or a pasted URL
    (``https://example.com/about``). Refuses IP addresses, single labels
    (except configured lab targets), odd characters and names that do not
    resolve to a public address.
    """
    host = normalize_hostname(value)
    if not host:
        if (value or "").strip():
            raise DomainError("That does not look like a domain name. Use letters, digits, "
                              "hyphens and dots only, for example example.co.uk.")
        raise DomainError("Please enter a website address such as example.co.uk.")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise DomainError("Please enter a domain name, not an IP address.")
    labels = host.split(".")
    lab = host in lab_target_hostnames()
    if not all(_LABEL_RE.match(label) for label in labels):
        raise DomainError("That does not look like a domain name. Use letters, digits, "
                          "hyphens and dots only, for example example.co.uk.")
    if len(labels) < 2 and not lab:
        raise DomainError("Please enter the full domain name, for example example.co.uk.")
    try:
        netguard.public_addresses(host)
    except (ScannerValidationError, OSError, UnicodeError, ValueError):
        raise DomainError(f"We could not find a public website at {host}. "
                          "Check the spelling and try again.") from None
    return host


# ---------------------------------------------------------------------------
# DNS provider guides
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Provider:
    key: str
    name: str
    ns_suffixes: Tuple[str, ...]
    steps: Tuple[str, ...]
    name_field: str = "Name"
    value_field: str = "Value"
    note: str = ""


PROVIDERS: Dict[str, Provider] = {p.key: p for p in (
    Provider(
        "godaddy", "GoDaddy", ("domaincontrol.com",),
        ("Sign in to GoDaddy and open your Domain Portfolio.",
         "Select the domain, then select DNS.",
         "Select Add New Record and choose TXT as the type.",
         "Fill in Name and Value as shown below, then select Save."),
        note="Enter the name without the domain name: GoDaddy adds it for you.",
    ),
    Provider(
        "123-reg", "123 Reg", ("123-reg.co.uk",),
        ("Log in to the 123 Reg Control Panel.",
         "Select Manage All next to Domains and choose the domain.",
         "Open DNS (in the older control panel: Manage DNS, then the Advanced DNS tab).",
         "Add a new TXT record with the Hostname and Value shown below, then save."),
        name_field="Hostname", value_field="Value / Destination",
    ),
    Provider(
        "ionos", "IONOS", ("ui-dns.com", "ui-dns.de", "ui-dns.org", "ui-dns.biz"),
        ("Log in to IONOS and go to Domains & SSL.",
         "Next to the domain, click the gear symbol under Actions and select DNS.",
         "Click Add Record and choose TXT.",
         "Fill in Host name and Value as shown below, then click Save."),
        name_field="Host name",
        note="IONOS can take up to an hour before other servers see the change.",
    ),
    Provider(
        "fasthosts", "Fasthosts", ("livedns.co.uk",),
        ("Log in to Fasthosts. Under Domains, choose Manage Domains.",
         "Select the domain, then Configure Advanced DNS.",
         "Scroll to the TXT records and click Add TXT record.",
         "Fill in Hostname and Destination TXT value as shown below, then click Save."),
        name_field="Hostname", value_field="Destination TXT value",
    ),
    Provider(
        "cloudflare", "Cloudflare", ("ns.cloudflare.com",),
        ("Log in to the Cloudflare dashboard and select the domain.",
         "Go to DNS, then Records.",
         "Click Add record and set Type to TXT.",
         "Fill in Name and Content as shown below, leave TTL on Auto, then click Save."),
        value_field="Content",
        note="Cloudflare adds the quotation marks itself; paste the value without them.",
    ),
)}

GENERIC_STEPS = (
    "Log in where your domain's DNS is managed (your domain registrar, hosting company "
    "or web agency).",
    "Open the DNS settings (sometimes called DNS zone, DNS records or Advanced DNS).",
    "Add a new record of type TXT.",
    "Fill in the name and value shown below and save. Some panels add your domain to the "
    "name automatically; if yours does, enter only the short name.",
)


@dataclass
class ProviderInfo:
    provider: Optional[Provider]
    zone: str = ""
    nameservers: List[str] = field(default_factory=list)


def _lookup_zone_ns(hostname: str) -> Tuple[str, List[str]]:
    """(zone apex, nameserver names). Raises dns.exception.DNSException."""
    zone = dns.resolver.zone_for_name(hostname, lifetime=NS_TIMEOUT)
    answer = dns.resolver.resolve(zone, "NS", lifetime=NS_TIMEOUT)
    zone_text = zone.to_text(omit_final_dot=True).lower()
    names = sorted(r.target.to_text(omit_final_dot=True).lower() for r in answer)
    return zone_text, names


def match_provider(nameservers: List[str]) -> Optional[Provider]:
    for provider in PROVIDERS.values():
        for ns in nameservers:
            if any(ns == s or ns.endswith("." + s) for s in provider.ns_suffixes):
                return provider
    return None


def detect_provider(hostname: str) -> ProviderInfo:
    """Find the zone and DNS provider of ``hostname`` (cached for an hour).

    Any DNS failure gives an empty result: the generic guide is shown.
    """
    key = f"web:ns:{hostname}"
    cached = cache.get(key)
    if cached is None:
        try:
            zone, names = _lookup_zone_ns(hostname)
        except (dns.exception.DNSException, OSError, ValueError) as exc:
            logger.info("NS lookup for %s failed: %s", hostname, type(exc).__name__)
            zone, names = "", []
        cached = {"zone": zone, "ns": names[:8]}
        cache.set(key, cached, NS_CACHE_SECONDS)
    return ProviderInfo(provider=match_provider(cached["ns"]), zone=cached["zone"],
                        nameservers=list(cached["ns"]))


def relative_record_name(hostname: str, zone: str) -> str:
    """The TXT record name without the zone, as most DNS panels want it.

    ``example.co.uk`` in zone ``example.co.uk`` -> ``_mercuryward``;
    ``shop.example.co.uk`` -> ``_mercuryward.shop``. Without a known zone the
    full name is returned.
    """
    full = txt_record_name(hostname)
    if zone and (hostname == zone or hostname.endswith("." + zone)):
        return full[: -(len(zone) + 1)]
    return full


# ---------------------------------------------------------------------------
# Quick check (passive scanners)
# ---------------------------------------------------------------------------

def passive_domain_scanners() -> List[str]:
    """Slugs of every passive scanner that takes a domain target and can run here.

    Browser scanners are left out while BROWSER_SCANS is "off".
    """
    return sorted(
        cls.slug for cls in scanners.all()
        if not getattr(cls, "is_active", False) and "domain" in getattr(cls, "target_kinds", ())
        and scanner_available(cls)
    )


@dataclass
class QuickCheckResult:
    started: List[str] = field(default_factory=list)
    scans: List[Scan] = field(default_factory=list)
    already_running: List[str] = field(default_factory=list)
    refused: List[Tuple[str, str]] = field(default_factory=list)


class StartRefused(Exception):
    """A scan was not started; the message is safe to show to the user."""


def _busy_scanners(user, hostname: str) -> set:
    return set(Scan.objects.filter(
        user=user, target__kind=Target.Kind.DOMAIN, target__value=hostname,
        status__in=[Scan.Status.QUEUED, Scan.Status.RUNNING],
    ).values_list("scanner", flat=True))


def start_scan(user, hostname: str, slug: str, *, operator: Optional[str] = None) -> Scan:
    """Start one scanner on one domain, with the same steps as the scan API.

    The scanner validates the target, ``assert_scan_allowed`` decides
    (re-checking the TXT record for an active scanner), the request is
    audit-logged (``scan_requested`` or ``scan_rejected``) and the scan is
    queued after commit. Raises :class:`StartRefused` otherwise.

    ``operator`` is what the audit log records as the requester: the login
    name by default, ``monitor:<name>`` for scheduled monitoring (W-06).
    """
    operator = operator or user.get_username()
    if not scanners.has(slug):
        raise StartRefused("Unknown check.")
    scanner = scanners.get(slug)()
    if not scanner.supports(Target.Kind.DOMAIN):
        raise StartRefused("This check cannot run on a domain.")

    def refuse(message: str, shown: str) -> StartRefused:
        AuditLog.record(AuditLog.Event.SCAN_REJECTED, target_value=hostname, scanner=slug,
                        operator=operator, detail=f"web: {message}")
        return StartRefused(shown)

    target = Target(kind=Target.Kind.DOMAIN, value=hostname, name=hostname)
    try:
        scanner.validate(target)
    except ScannerValidationError as exc:
        raise refuse(str(exc), f"The check cannot run on {hostname}: {exc}") from None
    saved, _ = Target.objects.get_or_create(
        kind=Target.Kind.DOMAIN, value=hostname, defaults={"name": hostname})
    try:
        assert_scan_allowed(scanner, saved, user, recheck_dns=True)
    except ScanNotAllowed as exc:
        raise refuse(str(exc), str(exc)) from None
    scan = Scan.objects.create(target=saved, scanner=slug, user=user,
                               requested_by=operator[:255])
    AuditLog.record(AuditLog.Event.SCAN_REQUESTED, scan=scan)
    try:
        enqueue_scan(scan)
    except Exception:  # broker down: enqueue_scan marked the scan failed
        raise StartRefused("The check was saved but could not be queued. "
                           "Please try again later.") from None
    return scan


def start_quick_check(user, hostname: str, *, operator: Optional[str] = None
                      ) -> QuickCheckResult:
    """Start every passive domain scanner on ``hostname`` (see :func:`start_scan`).

    A scanner that already has a queued or running scan by this user for this
    host is not started again.
    """
    result = QuickCheckResult()
    busy = _busy_scanners(user, hostname)
    for slug in passive_domain_scanners():
        if slug in busy:
            result.already_running.append(slug)
            continue
        try:
            scan = start_scan(user, hostname, slug, operator=operator)
        except StartRefused as exc:
            result.refused.append((slug, str(exc)))
            continue
        result.started.append(slug)
        result.scans.append(scan)
    return result


# ---------------------------------------------------------------------------
# "Send to my web person"
# ---------------------------------------------------------------------------

def send_web_person_email(*, user, hostname: str, token: str, recipient: str,
                          zone: str = "") -> None:
    """Send the DNS instructions to ``recipient`` (the address the user typed).

    The e-mail says who asked, what the record allows and that it should not
    be added for an unknown sender: a record added for a stranger would let
    them run deeper checks on the site. Raises on a sending error. Neither the
    token nor the recipient is logged.
    """
    context = {
        "requester": user.get_username(),
        "hostname": hostname,
        "record_name": txt_record_name(hostname),
        "short_name": relative_record_name(hostname, zone),
        "record_value": txt_record_value(token),
    }
    message = EmailMessage(
        subject=f"Please add a DNS record for {hostname} (Mercury Ward)",
        body=render_to_string("web/email/web_person.txt", context),
        from_email=getattr(settings, "DEFAULT_FROM_EMAIL", None),
        to=[recipient],
    )
    message.send(fail_silently=False)
    logger.info("web-person e-mail sent for %s by %s", hostname, user.get_username())
