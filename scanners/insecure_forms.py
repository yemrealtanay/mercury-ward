"""Forms that send what visitors type without encryption (S4-03), passive, no browser.

One ``GET`` of the page the user gave through ``netguard.safe_get``
(redirects followed as by any visitor, at most :data:`MAX_BODY_BYTES` of HTML
read). Its ``<form>`` elements are parsed (:mod:`scanners.page_html`); no
form is filled in or sent, and no other page is requested.

* ``form-sends-over-http``: the form's target (``action``, resolved against
  the page) is ``http://`` while the page is ``https://``, or the action is
  written as an absolute ``http://`` address (it would stay unencrypted even
  after the page itself moves to HTTPS).
* ``form-page-over-http``: the page with the form is itself served over
  ``http://``, so the form can be changed on the way and what is typed is
  sent unencrypted.

Severity per form from its field **types**: ``password``, ``email``, ``tel``
or a name field (by ``autocomplete``, ``name`` or ``id``) → high; anything
else → medium. Forms with no field a visitor fills in (only hidden fields
and buttons) and ``method="dialog"`` forms are ignored. Evidence: the form
action as host + path (no query), the method and the field types; never field
names or values.

Forms added by JavaScript, and scripts that send form data elsewhere, are not
seen (always in ``checks_skipped``).
"""

from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urlsplit

from . import page_html
from .base import BaseScanner, FindingData, ScanResult
from .http_headers import HttpHeadersScanner
from .privacy_notice import fetch_home
from .registry import scanners

FINDING_CODES = [
    "insecure-forms.form-sends-over-http",
    "insecure-forms.form-page-over-http",
]

CHECKS = ["forms-on-page", "form-targets", "page-encryption"]

MAX_BODY_BYTES = 512 * 1024
MAX_FINDINGS_PER_CODE = 10
SENSITIVE_TYPES = frozenset({"password", "email", "tel"})
NAME_LABEL = "text (name)"


def _skip(check: str, reason: str) -> Dict[str, str]:
    return {"check": check, "reason": reason}


def field_types(form: page_html.Form) -> List[str]:
    """Types of the fields a visitor fills in (hidden fields left out)."""
    types = []
    for item in form.fields:
        if item.type == "hidden":
            continue
        types.append(NAME_LABEL if item.name_like and item.type in ("text", "search", "")
                     else item.type)
    return types


def severity_for(types: List[str]) -> str:
    return "high" if any(t in SENSITIVE_TYPES or t == NAME_LABEL for t in types) else "medium"


def analyse(page_url: str, page: page_html.ParsedPage) -> Dict[str, Any]:
    page_http = urlsplit(page_url).scheme == "http"
    sends: List[FindingData] = []
    page_over: List[FindingData] = []
    summary = []
    ignored = 0
    for index, form in enumerate(page.forms, start=1):
        if form.method == "dialog":
            ignored += 1
            continue
        types = field_types(form)
        if not types:
            ignored += 1
            continue
        raw_action = form.action
        if not raw_action or raw_action.lower().startswith("javascript:"):
            action = page_url.split("#", 1)[0]
        else:
            action = page_html.resolve(page_url, page, raw_action)
        scheme = urlsplit(action).scheme.lower()
        explicit_http = raw_action.lower().startswith("http://")
        severity = severity_for(types)
        evidence = {"form": index, "action": page_html.host_and_path(action),
                    "method": form.method, "field_types": sorted(set(types)),
                    "field_count": len(types)}
        summary.append({**evidence, "action_scheme": scheme})
        sensitive = severity == "high"
        what = ("passwords, e-mail addresses, phone numbers or names" if sensitive
                else "what visitors type")
        if scheme == "http" and (not page_http or explicit_http):
            sends.append(FindingData(
                code="insecure-forms.form-sends-over-http",
                severity=severity,
                title=f"A form sends {'personal details' if sensitive else 'its data'} "
                      "without encryption (http://)",
                description=(
                    f"Form {index} on the page sends {what} to an http:// address "
                    f"({evidence['action']}), so it travels unencrypted and can be read or "
                    "changed on the way. The scanner did not fill in or send the form."),
                location=page_url,
                evidence=evidence,
            ))
        if page_http:
            page_over.append(FindingData(
                code="insecure-forms.form-page-over-http",
                severity=severity,
                title=f"A form {'asking for personal details ' if sensitive else ''}is on a page "
                      "served without encryption (http://)",
                description=(
                    f"Form {index} is on a page that was loaded over plain http://, so the form "
                    f"can be changed on the way and {what} is not protected. The scanner did "
                    "not fill in or send the form."),
                location=page_url,
                evidence=evidence,
            ))
    findings = sends[:MAX_FINDINGS_PER_CODE] + page_over[:MAX_FINDINGS_PER_CODE]
    return {"findings": findings,
            "metadata": {"page_https": not page_http, "forms": summary[:20],
                         "form_count": len(page.forms), "forms_ignored": ignored}}


class InsecureFormsScanner(BaseScanner):
    """Reads the forms of one page (no browser, nothing submitted)."""

    slug = "insecure-forms"
    name = "Forms without encryption"
    target_kinds = ("url", "domain")
    is_active = False

    def validate(self, target) -> None:
        HttpHeadersScanner().validate(target)

    def run(self, target, *, scan=None) -> ScanResult:
        url = HttpHeadersScanner.build_url(target.value)
        home, problem, response = fetch_home(self, url)
        base = {"requested_url": url, "final_url": response.url or url,
                "status_code": response.status_code, "requests": 1}
        always = [
            _skip("forms-built-by-scripts",
                  "only forms in the page's HTML are read; forms added by scripts, and scripts "
                  "that send form data somewhere else, are not seen"),
            _skip("other-pages", "only the given page is read, not the rest of the website"),
        ]
        if home is None:
            return ScanResult(findings=[], checks_run=[],
                              checks_skipped=[_skip(c, f"not checked: {problem}") for c in CHECKS]
                              + always, metadata={**base, "finding_count": 0})
        outcome = analyse(home.url, home.page)
        skipped = list(always)
        if home.truncated:
            skipped.append(_skip("html-after-size-limit",
                                 f"only the first {MAX_BODY_BYTES // 1024} KB of the page were read"))
        return ScanResult(findings=outcome["findings"], checks_run=list(CHECKS),
                          checks_skipped=skipped,
                          metadata={**base, "finding_count": len(outcome["findings"]),
                                    **outcome["metadata"]})


scanners.register(InsecureFormsScanner)
