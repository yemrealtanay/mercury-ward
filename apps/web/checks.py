"""Website checks: the group of scans the user sees as one result (W-08).

A quick check or a scheduled monitoring run starts one scan per passive
scanner. :class:`~apps.web.models.WebsiteCheck` keeps them together so the
interface can show one progress bar, one result and one pair of reports. The
plain result reuses the combined business report (:mod:`reports.combined`):
library texts and severities only, never scanner output.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from apps.scans.models import Finding, Scan
from reports import REPORT_KINDS, ReportNotReady
from reports import combined as combined_report

from .models import CheckReportFile, WebsiteCheck

FINISHED = (Scan.Status.SUCCEEDED, Scan.Status.FAILED)

KIND_LABELS = {
    "business": ("Report for you", "Plain language: what we found and what to do first."),
    "technical": ("Report for your web developer",
                  "Every detail they need to fix it: where, what we saw, how to fix."),
}


def create(user, hostname: str, scans, source: str = WebsiteCheck.Source.MANUAL
           ) -> Optional[WebsiteCheck]:
    """Group ``scans`` as one check; ``None`` when nothing was started."""
    scans = list(scans)
    if not scans:
        return None
    check = WebsiteCheck.objects.create(user=user, hostname=hostname, source=source)
    check.scans.set(scans)
    return check


def latest_running(user, hostname: str) -> Optional[WebsiteCheck]:
    """The newest check of ``hostname`` that still has a queued or running scan."""
    return (WebsiteCheck.objects.filter(
        user=user, hostname=hostname,
        scans__status__in=[Scan.Status.QUEUED, Scan.Status.RUNNING])
        .order_by("-started_at").first())


@dataclass
class Progress:
    total: int = 0
    done: int = 0
    succeeded: int = 0
    failed: int = 0

    @property
    def finished(self) -> bool:
        return self.done >= self.total

    @property
    def percent(self) -> int:
        return int(round(100 * self.done / self.total)) if self.total else 100


def progress(scans: List[Scan]) -> Progress:
    p = Progress(total=len(scans))
    for scan in scans:
        if scan.status in FINISHED:
            p.done += 1
        if scan.status == Scan.Status.SUCCEEDED:
            p.succeeded += 1
        elif scan.status == Scan.Status.FAILED:
            p.failed += 1
    return p


def scans_of(check: WebsiteCheck) -> List[Scan]:
    return list(check.scans.select_related("target").order_by("scanner"))


@dataclass
class Result:
    """What the result page and the lists show for one check."""

    check: WebsiteCheck
    scans: List[Scan]
    progress: Progress
    light: str = ""            # "red", "amber", "green"; "" while running / nothing ran
    headline: str = ""
    sentence: str = ""
    green_caveat: str = ""
    todo: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    #: Rows the owner marked "not applicable" ({"codes", "title", "count"}).
    not_applicable: List[Dict[str, Any]] = field(default_factory=list)
    skip_reasons: List[Dict[str, Any]] = field(default_factory=list)
    checks_run_count: int = 0
    disclaimer: str = ""

    @property
    def reportable(self) -> bool:
        return self.progress.finished and self.progress.succeeded > 0


def result(check: WebsiteCheck, *, with_findings: bool = True) -> Result:
    scans = scans_of(check)
    res = Result(check=check, scans=scans, progress=progress(scans))
    if not res.reportable:
        return res
    try:
        if with_findings:
            ctx = combined_report.build_business_context(scans)
            rows = combined_report.finding_rows(scans)
            res.findings = rows["findings"]
            res.not_applicable = rows["not_applicable"]
            res.todo = ctx["todo"][:3]
            res.skip_reasons = ctx["skip_reasons"]
            res.checks_run_count = ctx["checks_run_count"]
            res.green_caveat = ctx["green_caveat"]
            res.disclaimer = ctx["disclaimer"]
            light, info = ctx["light"], ctx["light_info"]
        else:
            summary = combined_report.build_summary(scans)
            light = summary["light"]
            from reports.business import LIGHTS

            info = LIGHTS[light]
    except ReportNotReady:  # pragma: no cover - reportable checked above
        return res
    res.light = light
    res.headline = info["headline"]
    res.sentence = info["sentence"]
    return res


def row_codes(check: WebsiteCheck, finding_id: int) -> List[str]:
    """The codes of the result-page row that holds finding ``finding_id``.

    Empty unless the finding belongs to one of the check's succeeded scans
    and has a code. A row is one plain title, so this is every code of the
    check's findings with the same plain title as that finding.
    """
    from explanations.loader import plain_texts

    findings = Finding.objects.filter(
        scan__in=check.scans.filter(status=Scan.Status.SUCCEEDED)).exclude(code="")
    found = findings.filter(pk=finding_id).values_list("code", flat=True).first()
    if not found:
        return []
    title = plain_texts(found)["title"]
    return sorted({code for code in findings.values_list("code", flat=True).distinct()
                   if plain_texts(code)["title"] == title})


def check_target(check: WebsiteCheck):
    """The one ``Target`` of the check's scans, or ``None`` (no scans / mixed targets)."""
    targets = {scan.target_id: scan.target for scan in scans_of(check)}
    return next(iter(targets.values())) if len(targets) == 1 else None


def report_rows(check: WebsiteCheck, res: Result) -> List[Dict[str, Any]]:
    """One row per report kind with the PDF state (only for a reportable check)."""
    if not res.reportable:
        return []
    files = {f.kind: f for f in CheckReportFile.objects.filter(website_check=check)
             .only("kind", "status")}
    rows = []
    for kind in REPORT_KINDS:
        label, blurb = KIND_LABELS.get(kind, (kind.capitalize() + " report", ""))
        pdf = files.get(kind)
        rows.append({"kind": kind, "label": label, "blurb": blurb,
                     "pdf_status": pdf.status if pdf else ""})
    # The owner's report first.
    rows.sort(key=lambda r: 0 if r["kind"] == "business" else 1)
    return rows
