# Reports

Code: `reports/`. Contract (used by the web UI and the CLI):

```python
REPORT_KINDS = ("technical", "business")
REPORT_FORMATS = ("html", "pdf")
render_report(scan, kind, fmt) -> bytes      # raises ReportNotReady
available_reports(scan) -> list[tuple[str, str]]
report_summary(scan) -> dict                 # S3-04, raises ReportNotReady
```

Ownership is checked by the callers, not here. Report generation makes no
network request (self-contained HTML, the PDF renderer refuses every fetch).

## Row helpers (for the web UI)

To show findings one by one (W-03/W-04) without rendering a whole report:

| Function | Input | Output |
| --- | --- | --- |
| `reports.business.finding_context(item)` | one `serialize_scan(scan)["findings"]` item (reads `code`, `severity`) | masked: the library's plain texts only (`title`, `impact` = what it means, `what_to_do`) plus `severity`, `priority_label` (the plain label of the severity, see "One severity scale"), `who_fixes`; no location, evidence values or description |
| `reports.business.cookie_summary(scans)` | scans (only succeeded `privacy-trackers` scans are read) | `None`, or `{"total", "advertising", "analytics", "text", "what_to_do"}`: cookie counts in plain sentences, never cookie names, domains or vendors |
| `reports.technical.finding_context(item)` | one `serialize_scan(scan)["findings"]` item | `code`, `severity`, title/location/description and evidence passed through `scanners.redact`, plus the library texts (`technical`, `why_it_matters`, `fix`, `references`) and `checked` |
| `reports.technical.skipped_context(item)` | one `coverage["checks_skipped"]` item | `{"check", "reason"}`, redacted |

### "What we checked" line

The technical reports (single and combined) show one short sentence under a
finding, for example *"Checked https://example.co.uk/: the
Strict-Transport-Security header was not present."* The business reports do
not: they show plain texts only (see "Plain texts" below). It is built by
`reports.evidence.evidence_line(item)` only from data the finding already has
(no new request):

- the address is the finding's `location` reduced to `scheme://host/path` (no
  user info, query string or fragment; a token-like path segment reduces it to
  the site address), or a bare hostname / `host:port`; it is redacted with
  `scanners.redact`. For `privacy-names.*` and `privacy-data-leaks.*` only the
  site address is shown, because a page path could name a person;
- the text is the optional `checked` field of `explanations/findings.yaml`,
  or the library `title` when there is none; never scanner text or evidence
  values;
- a finding without a usable location (or with an unknown code) gets no line.

The ownership check belongs to the caller: only pass findings of a scan the
user owns (or staff). `_finding` / `_skipped` are deprecated aliases of these
functions and will be removed later.

| Report | For | Language | Texts from |
| --- | --- | --- | --- |
| Technical (S2-06) | developers | English | `explanations/findings.yaml` (technical fields) + redacted evidence |
| Business (S3-01) | business owners | UK English, plain | `explanations/findings.yaml` (`plain`, `who_fixes`); the label of each finding from `reports/severity.py` |
| Summary (S3-04) | both reports, CLI JSON, later e-mail and web | UK English, plain | `explanations/summary.yaml` |

### Marked as not applicable by the user

A logged-in owner can mark a finding on their result page as "not
applicable", with an optional plain-text note (at most 500 characters), and
undo it (`apps.scans.models.FindingFeedback`, one row per user, target and
finding code; `apps.scans.feedback`). In every later report of the same user
and target (business, technical, single and combined, and the summary) the
finding is not deleted: it moves to its own section "Marked as not
applicable by the user" and is left out of the traffic light, the counts,
the to-do lists and the changes. The note is never in a report, an e-mail or
the admin: only the user who wrote it sees it, on their result page. The
admin shows only how often each finding code was marked. Scans without a
user (the public check) never have marks.

### Plain texts

Every finding code has a `plain` mapping in `explanations/findings.yaml` that
answers three questions for someone who is not at home with computers:
`title` (what we found, at most 8 words), `what_it_means` (1-2 sentences) and
`what_to_do` (1-2 sentences, often "Tell your web developer: ..."). No
abbreviations or technical terms; "cookie" is the one allowed term and is
explained where it first appears. `tests/test_explanations.py` checks every
code. These are the only finding texts in the business report (HTML and
PDF), the public check's e-mail and the result page (`apps/web`). Header
names, cookie lists, raw values and addresses stay in the technical report.

The business report adds a cookie summary from the tracker check
(`cookie_summary`), for example *"Your website sets 6 cookies before visitors
agree to them. 2 of them are used for advertising."*, followed by what to do.
Cookie names appear only in the technical report (in the evidence of the
tracker and cookie findings); the full first-visit list is in the scan data
(`metadata.cookies`, JSON API).

### Scope in plain words ("What we checked")

The business report (single and combined) and the public check's e-mail give
no check counts. `reports.business.plain_coverage(checks_run, checks_skipped)`
(`reports.combined.plain_coverage(scans)` for a group) splits the skipped
checks with `skip_kind(reason)`:

- **known limits** of the check (one page, nothing clicked, seed data lists,
  another site, does not apply): one calm sentence and no count, for the
  combined check *"This check looks at your home page the way a visitor sees
  it; the technical report lists what it does not cover."*;
- **checks that could not run** (no answer, time-out, error, refused, the test
  browser could not run, a scan that failed or did not finish): one short line
  with their number, *"3 checks could not finish this time, ..."*.

A reason that matches neither keyword list is a known limit. The technical
report keeps the full list of checks run and skipped with each reason, and
its `coverage_note`.

**The free public check** (`/check/`, no account) runs only the scanners of
three areas (`apps/public/scope.py`): a secure connection and a valid
certificate (`tls-certificate`), protection against fake e-mails
(`email-security`; only SPF and DMARC are shown: MTA-STS and TLS-RPT
findings and checks are left out of the free check's reports, summary and
e-mail by `FREE_HIDDEN` and `reports.combined.hidden_parts`, and the scanner
is named "Email security (SPF, DMARC)" there, while the scan
data and every logged-in check keep them), and cookies and cookie consent
(`cookie-flags`, `privacy-consent`, `privacy-trackers`). Its business report,
technical report and e-mail replace the limits sentence above with the three
areas, a sentence for an area that could not run here (the browser checks on
the browser-free image), a plain list headed *"The full check also looks
at:"* (security headers, files that should not be public, out-of-date
software, people's names, personal data passed on, the privacy notice, forms,
other addresses, secure delivery of your e-mails, more than one page) and *"Want the full check? Contact
Iceberg Digital."*, with the contact from `PUBLIC_FULL_CHECK_CONTACT` (an
e-mail address or an `https://` link; unset or invalid: no link). The "could
not finish" line stays as it is. A logged-in user's checks keep every passive
scanner and the limits sentence.

## One severity scale

`reports/severity.py` is the only place that maps a technical severity to a
plain label and a colour; every report, the public check's e-mail and the
web pages read it (the web pages through the stylesheet `/severity.css`,
because their CSP allows no inline style):

| Severity | Plain label | Colour |
| --- | --- | --- |
| critical | Fix now | `#991b1b` |
| high | Fix soon | `#c2410c` |
| medium | Good to fix | `#a16207` |
| low | Small improvement | `#1d4ed8` |
| info | For information | `#4b5563` |

The technical report shows both names ("Medium · Good to fix"), the business
report and the e-mail the plain label. The explanation library has no
priority of its own any more. `tests/test_severity_scale.py` checks that all
of them agree.

## Notes in the technical report

A scanner can explain how it checked something in `metadata["notes"]` (a
list of short strings, at most 10 shown). The technical reports (single and
combined) list them under "Notes"; they are not findings and never appear in
the business report. Today `email-security` writes one when the hostname is an
alias (CNAME) and its organisational domain was checked instead.

## Summary (S3-04): rule-based, no AI

`reports/summary.py`, `build_summary(scan, audience="general")`; the public
entry point is `reports.report_summary(scan)` (`ReportNotReady` while the scan
is queued, running or failed).

| Field | Content |
| --- | --- |
| `light` | `red` / `amber` / `green`, from `business.traffic_light` |
| `headline` | one sentence that starts with the traffic-light headline; its own sentence when there are no findings |
| `counts` | findings per severity plus `total` |
| `top_actions` | at most 3, in the business report's to-do order (most severe first): `title` (business title), `severity`, `priority_label`, `who_fixes` |
| `coverage_note` | how many checks ran / were skipped, in plain words; "Some checks used limited data" when a scanner says its data was incomplete (today: `known-vulnerabilities:complete-data`, i.e. only seed known-vulnerability data) |
| `changes_since_last` | `None`, or `previous_scan_date`, `new`, `resolved` (`[{code, title, count}]`) and `unchanged_count` |
| `text` | 2–4 plain sentences: target and date, how many items, the first thing to do, what changed |

"What changed" compares this scan with the latest **earlier succeeded** scan
of the **same user**, the **same target** (the `Target` row, whose value is
normalised and unique) and the **same scanner**. Another user's scans, failed
or unfinished scans and scans without a user are never compared. Findings are
matched by `(code, location)`, but locations are never returned or shown: the
business report lists only business titles, the technical report lists codes
and library titles. Codes not in the explanation library are returned as
`null`.

Where it appears:

- Business report: a "Summary" box right after the cover (only `text`; the
  headline is not repeated because "Overall status" already shows it) and
  "What changed since your last check" only when there is a previous scan.
- Technical report: a short summary paragraph on the cover and a "Changes since
  the last scan" table (codes, no locations) only when there is a previous scan.
- `manage.py report <id> --format json`: a `summary` key (`null` for a scan
  that has not succeeded); all other fields are unchanged.

Template rules (`explanations/summary.yaml`, checked by `tests/test_summary.py`):
every template has a fixed set of fields (`reports.summary.TEMPLATE_FIELDS`);
a missing or extra placeholder, or attribute/index access, fails loudly. Field
values are counts, dates, the target masked with `redact_text`, and texts from
`summary.yaml` / `findings.yaml`. Scanner text (titles, descriptions,
locations, evidence) never goes into a template or into the summary dict.
Templates are UK English, plain, not sector-specific and use no technical terms.
HTML escaping is done by the report templates (autoescape).

### Why there is no AI

- The RoE does not allow findings of Iceberg or of customers to be sent to any
  AI tool or outside service.
- So the summary is deterministic: the same scan always gives the same text. No
  network call, no model call, no new dependency, no AI setting.
- V2: optional, opt-in, only masked codes and counts.
