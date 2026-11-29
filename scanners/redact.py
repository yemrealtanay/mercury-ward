"""Secret and personal-data redaction (S2-04).

One module, one job: replace secrets and personal data in text with
``[REDACTED:<kind>]`` before it is stored or logged. The original value is
never kept, hashed or counted anywhere; only the kind is.

Kinds:

========================  ====================================================
``private-key``           ``-----BEGIN ... PRIVATE KEY-----`` blocks (also cut
                          off ones without an END line)
``password``              password in a connection URL
                          (``postgres://user:<pw>@host``)
``aws-key``               AWS access key IDs (``AKIA...``, ``ASIA...``)
``github-token``          ``ghp_``/``gho_``/``ghu_``/``ghs_``/``ghr_`` tokens,
                          ``github_pat_`` fine-grained tokens
``slack-token``           ``xox?-`` tokens and Slack webhook URLs
``stripe-key``            ``sk_``/``rk_`` live and test keys, ``whsec_``
``google-key``            ``AIza`` API keys, ``ya29.`` OAuth tokens, ``GOCSPX-``
``jwt``                   JSON Web Tokens (``eyJ...eyJ...sig``)
``secret``                ``Authorization`` header values, ``Bearer`` tokens,
                          generic ``password=``/``api_key:``/``token=``... pairs
                          and string values under such dict keys
``card-number``           13-19 digit card-like numbers that pass the Luhn check
``uk-ni-number``          UK National Insurance numbers
``email``                 e-mail addresses
``phone``                 UK national (``07...``, ``020 ...``) and international
                          (``+44 ...``, ``+1 ...``) phone numbers
========================  ====================================================

Each kind is also found when it is URL-encoded (``jane%40example.com``,
``%2B447700900123``, ``token%3D...``, double encoded ``%2540``): the text is
decoded for matching, and only the encoded characters of the value are
replaced, so the rest of the URL keeps its encoding.

False positives are kept low on purpose: nothing is redacted just for looking
random. Finding codes, SHA-256 digests, UUIDs, version numbers, certificate
fingerprints and serials, IP addresses, dates and ports pass through unchanged
(``tests/test_redact.py``).

Entry points:

* :func:`redact_text` / :func:`redact_value` (nested dict/list/tuple),
* :func:`redact_scan_result` – used by the worker between ``scanner.run`` and
  the database write, so no scanner can skip it,
* :class:`RedactingFilter` and :func:`install_log_redaction` for logging.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Callable, List, Tuple

MARK_PREFIX = "[REDACTED:"


def mark(kind: str) -> str:
    return f"{MARK_PREFIX}{kind}]"


# --- Patterns ---------------------------------------------------------------
# Order matters: whole blocks and URLs first, then provider tokens (so the
# generic key=value rule does not label them as plain "secret"), then the
# personal data patterns.

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"
    r"(?:.*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|.*\Z)",
    re.DOTALL,
)

# scheme://user:password@host  -> keep scheme, user and host.
_URL_PASSWORD_RE = re.compile(
    r"(?P<prefix>\b[A-Za-z][A-Za-z0-9+.-]*://[^\s:/?#@\[\]]*:)"
    r"(?P<pw>[^\s/?#@]+)(?=@)"
)

_SLACK_WEBHOOK_RE = re.compile(
    r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/-]+"
)

_TOKEN_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("aws-key", re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROA)[0-9A-Z]{16}(?![A-Za-z0-9])")),
    ("github-token", re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])")),
    ("slack-token", re.compile(r"(?<![A-Za-z0-9])xox[abposre]-[A-Za-z0-9-]{10,}")),
    ("stripe-key", re.compile(r"(?<![A-Za-z0-9_])(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}|whsec_[A-Za-z0-9]{20,})(?![A-Za-z0-9_])")),
    ("google-key", re.compile(r"(?<![A-Za-z0-9_-])(?:AIza[0-9A-Za-z_-]{35}|ya29\.[0-9A-Za-z_-]{20,}|GOCSPX-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")),
]

# "Authorization: Bearer abc", "Authorization: Basic dXNlcjpwYXNz".
_AUTH_HEADER_RE = re.compile(
    r"(?P<prefix>(?i:\b(?:proxy-)?authorization)[\"']?\s*[:=]\s*[\"']?"
    r"(?:(?i:bearer|basic|token|digest|bot)\s+)?)"
    r"(?P<val>(?!\[REDACTED:)[^\s\"',;]+)"
)
_BEARER_RE = re.compile(
    r"(?P<prefix>(?i:\bbearer)\s+)(?P<val>(?!\[REDACTED:)[A-Za-z0-9._~+/=-]{12,})"
)

#: Words that make an identifier secret when they are its last part:
#: ``DB_PASSWORD``, ``aws_secret_access_key``, ``client-secret``,
#: ``GITHUB_TOKEN``, ``api.key``. ``max_tokens``, ``passwordless`` or
#: ``token_type`` do not match.
_SECRET_WORDS = (
    r"password|passwd|pass|secret|token|"
    r"api[_.-]?key|apikey|access[_.-]?key|secret[_.-]?key|private[_.-]?key|"
    r"signing[_.-]?key|encryption[_.-]?key|master[_.-]?key|"
    r"client[_.-]?secret|session[_.-]?id|sessionid|credentials?"
)
_SECRET_IDENT = rf"(?:[A-Za-z0-9]+[_.-])*(?:{_SECRET_WORDS})"
_SECRET_KEY_RE = re.compile(rf"^{_SECRET_IDENT}$", re.IGNORECASE)
_SECRET_DICT_KEYS = {"authorization", "proxy-authorization", "cookie", "set-cookie"}

_KEY_VALUE_RE = re.compile(
    rf"(?P<prefix>(?<![A-Za-z0-9])(?i:{_SECRET_IDENT})(?![A-Za-z0-9])[\"']?\s*[:=]\s*)"
    r"(?:(?P<q>[\"'])(?P<qval>(?!\[REDACTED:)[^\"'\r\n]{1,512})(?P=q)"
    r"|(?P<val>(?!\[REDACTED:)[^\s\"'&,;<>(){}\[\]]{3,}))"
)

# Card numbers: 13-19 digits, plain or in 4-digit groups (Amex 4-6-5),
# leading digit 2-6 (Mastercard/Visa/Amex/Discover...), Luhn-valid.
_CARD_RE = re.compile(
    r"(?<![\w.:/+-])"
    r"(?:\d{13,19}|\d{4}(?:[ -]\d{4}){2,3}(?:[ -]\d{1,3})?|\d{4}[ -]\d{6}[ -]\d{5})"
    r"(?![\w:/-]|\.\d)"
)

# UK National Insurance number: two letters (with the official exclusions),
# six digits, suffix A-D. Upper case only, as printed.
_NI_RE = re.compile(
    r"(?<![A-Za-z0-9])(?!BG|GB|KN|NK|NT|TN|ZZ)"
    r"[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D](?![A-Za-z0-9])"
)

_EMAIL_RE = re.compile(
    r"(?<![\w.%+/-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w-])"
)

# International: "+" country code, then 7-14 more digits in groups.
_INTL_PHONE_RE = re.compile(
    r"(?<![\w+])\+\d{1,3}(?:[ .-]?\(0\))?(?:[ .-]?\(?\d{1,4}\)?){1,5}(?![\w:-]|[ .-]\d)"
)
# UK national: 0 + area/mobile prefix, 10 or 11 digits in total.
_UK_PHONE_RE = re.compile(
    r"(?<![\w.:+/-])(?:\(0\d{2,4}\)|0\d{2,4})[ -]?\d{3,4}[ -]?\d{3,4}(?![\w:/-]|[ .-]\d)"
)


def _digits(text: str) -> str:
    return "".join(ch for ch in text if ch.isdigit())


def luhn_valid(number: str) -> bool:
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not digits:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _card(match: re.Match) -> str:
    text = match.group(0)
    digits = _digits(text)
    if (13 <= len(digits) <= 19 and digits[0] in "23456"
            and len(set(digits)) > 1 and luhn_valid(digits)):
        return mark("card-number")
    return text


def _intl_phone(match: re.Match) -> str:
    text = match.group(0)
    return mark("phone") if 8 <= len(_digits(text)) <= 15 else text


def _uk_phone(match: re.Match) -> str:
    text = match.group(0)
    digits = _digits(text)
    if len(digits) in (10, 11) and digits[1] in "1235789":
        return mark("phone")
    return text


def _key_value(match: re.Match) -> str:
    if match.group("q"):
        q = match.group("q")
        return f"{match.group('prefix')}{q}{mark('secret')}{q}"
    return f"{match.group('prefix')}{mark('secret')}"


_RULES: List[Tuple[re.Pattern, Callable[[re.Match], str] | str]] = [
    (_PRIVATE_KEY_RE, mark("private-key")),
    (_URL_PASSWORD_RE, lambda m: f"{m.group('prefix')}{mark('password')}"),
    (_SLACK_WEBHOOK_RE, mark("slack-token")),
    *[(pattern, mark(kind)) for kind, pattern in _TOKEN_PATTERNS],
    (_AUTH_HEADER_RE, lambda m: f"{m.group('prefix')}{mark('secret')}"),
    (_BEARER_RE, lambda m: f"{m.group('prefix')}{mark('secret')}"),
    (_KEY_VALUE_RE, _key_value),
    (_CARD_RE, _card),
    (_NI_RE, mark("uk-ni-number")),
    (_EMAIL_RE, mark("email")),
    (_INTL_PHONE_RE, _intl_phone),
    (_UK_PHONE_RE, _uk_phone),
]


def redact_text(text: str) -> str:
    """Return ``text`` with every secret and personal value replaced.

    Values hidden by URL encoding (``jane%40example.com``, ``%2B44...``,
    double encoded ``%2540``) are found too; see :func:`_redact_encoded`.
    Idempotent: redacting already redacted text changes nothing.
    """
    if not text or not isinstance(text, str):
        return text
    for pattern, repl in _RULES:
        text = pattern.sub(repl, text)
    return _redact_encoded(text)


# --- URL-encoded values -----------------------------------------------------
# A tracker URL such as ``?em=jane%40example.com`` or ``?ph=%2B447700900123``
# hides the value from the patterns above. The text is percent-decoded (up to
# MAX_DECODE_LAYERS times, for ``%2540``), the patterns are run on the decoded
# text, and every match is mapped back to the encoded characters it came from:
# those are replaced in the original text, so the output keeps its encoding
# and only the value itself becomes ``[REDACTED:<kind>]``.

MAX_DECODE_LAYERS = 3
_PERCENT_RE = re.compile(r"%([0-9A-Fa-f]{2})")


def _decode_layer(text: str) -> Tuple[str, List[Tuple[int, int]]]:
    """Decode ASCII ``%XX`` escapes once.

    Returns the decoded text and, for each of its characters, the span in
    ``text`` it came from. Non-ASCII bytes (``%C3``) and ``+`` are kept as
    they are: ``+`` is part of e-mail addresses and phone numbers.
    """
    out: List[str] = []
    spans: List[Tuple[int, int]] = []
    pos = 0
    for match in _PERCENT_RE.finditer(text):
        value = int(match.group(1), 16)
        if value >= 0x80:
            continue
        for index in range(pos, match.start()):
            out.append(text[index])
            spans.append((index, index + 1))
        out.append(chr(value))
        spans.append(match.span())
        pos = match.end()
    for index in range(pos, len(text)):
        out.append(text[index])
        spans.append((index, index + 1))
    return "".join(out), spans


def _common_affixes(old: str, new: str) -> Tuple[int, int]:
    """Lengths of the common prefix and suffix of ``old`` and ``new``."""
    limit = min(len(old), len(new))
    prefix = 0
    while prefix < limit and old[prefix] == new[prefix]:
        prefix += 1
    suffix = 0
    while suffix < limit - prefix and old[-1 - suffix] == new[-1 - suffix]:
        suffix += 1
    return prefix, suffix


def _redact_encoded(text: str) -> str:
    """Mask values that only show up once ``text`` is percent-decoded."""
    if not _PERCENT_RE.search(text):
        return text
    decoded = text
    spans = [(index, index + 1) for index in range(len(text))]
    for _ in range(MAX_DECODE_LAYERS):
        if not _PERCENT_RE.search(decoded):
            break
        layer_text, layer_spans = _decode_layer(decoded)
        if layer_text == decoded:
            break
        spans = [(spans[start][0], spans[end - 1][1]) for start, end in layer_spans]
        decoded = layer_text
    if decoded == text:
        return text

    claimed: List[Tuple[int, int]] = []
    edits: List[Tuple[int, int, str]] = []
    for pattern, repl in _RULES:
        for match in pattern.finditer(decoded):
            start, end = match.span()
            if start == end or any(start < c_end and c_start < end for c_start, c_end in claimed):
                continue
            old = match.group(0)
            new = repl if isinstance(repl, str) else repl(match)
            if new == old:
                continue
            # Keep what the rule keeps ("password=" in front, a closing quote).
            prefix, suffix = _common_affixes(old, new)
            masked_start, masked_end = start + prefix, end - suffix
            if masked_start >= masked_end:
                continue
            claimed.append((start, end))
            edits.append((spans[masked_start][0], spans[masked_end - 1][1],
                          new[prefix:len(new) - suffix]))
    for start, end, replacement in sorted(edits, reverse=True):
        text = text[:start] + replacement + text[end:]
    return text


def is_secret_key(key: Any) -> bool:
    """True if a mapping key names a secret (``password``, ``api_key``, ...)."""
    if not isinstance(key, str):
        return False
    key = key.strip()
    return key.lower() in _SECRET_DICT_KEYS or bool(_SECRET_KEY_RE.match(key))


def redact_value(value: Any) -> Any:
    """Redact strings anywhere inside ``value`` (dicts, lists, tuples).

    Returns new containers; the input is not modified. Dict keys are redacted
    as text, and a non-empty string stored under a secret-looking key
    (``password``, ``api_key``, ``Authorization`` ...) is replaced as a whole.
    Integers are checked as text (a card number stored as a number); other
    values (bool, float, None) are returned unchanged.
    """
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, bool) or value is None or isinstance(value, float):
        return value
    if isinstance(value, int):
        text = str(value)
        redacted = redact_text(text)
        return value if redacted == text else redacted
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            new_key = redact_text(key) if isinstance(key, str) else key
            if (is_secret_key(key) and isinstance(item, str) and item.strip()
                    and not item.startswith(MARK_PREFIX)):
                out[new_key] = mark("secret")
            else:
                out[new_key] = redact_value(item)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        return [redact_value(item) for item in value]
    return value


def redact_scan_result(result):
    """Return a copy of a ``ScanResult`` with every text field redacted.

    Covers each finding's title, description, location and evidence (nested),
    metadata, ``checks_run``/``checks_skipped`` (the coverage section) and
    discovered assets. Severity and finding code are fixed values chosen by
    the scanner and are kept as they are.

    Only the attributes the worker stores are read (``findings``,
    ``metadata``, ``coverage``, ``assets``), so any object shaped like a
    ``ScanResult`` is accepted; a real ``ScanResult`` is always returned.
    """
    from .base import FindingData, ScanResult

    findings = [
        FindingData(
            severity=finding.severity,
            code=finding.code,
            title=redact_text(finding.title),
            description=redact_text(finding.description or ""),
            location=redact_text(finding.location or ""),
            evidence=redact_value(dict(finding.evidence or {})),
        )
        for finding in (result.findings or [])
    ]
    coverage = dict(result.coverage or {})
    return ScanResult(
        findings=findings,
        metadata=redact_value(dict(result.metadata or {})),
        checks_run=redact_value(list(coverage.get("checks_run") or [])),
        checks_skipped=redact_value([dict(item) for item in coverage.get("checks_skipped") or []]),
        assets=redact_value(list(getattr(result, "assets", None) or [])),
    )


# --- Logging ----------------------------------------------------------------

def _redact_record(record: logging.LogRecord) -> None:
    """Redact ``record`` in place: message, exception text and stack."""
    if getattr(record, "_mw_redacted", False):
        return
    try:
        message = record.getMessage()
    except Exception:  # noqa: BLE001 - a bad format string must not lose the record
        message = str(record.msg)
    record.msg = redact_text(message)
    record.args = None
    if record.exc_info and not record.exc_text:
        record.exc_text = logging.Formatter().formatException(record.exc_info)
    if record.exc_text:
        record.exc_text = redact_text(record.exc_text)
    if record.stack_info:
        record.stack_info = redact_text(record.stack_info)
    record._mw_redacted = True


class RedactingFilter(logging.Filter):
    """Logging filter that redacts every record it sees (never drops one)."""

    def filter(self, record: logging.LogRecord) -> bool:
        _redact_record(record)
        return True


_installed_factory = None


def install_log_redaction() -> None:
    """Redact every log record of the process when it is created.

    Handler filters only see records that reach handlers configured in
    ``LOGGING``; Celery replaces the root handlers in the worker, and tests
    add their own. Wrapping the record factory covers all of them. The
    handlers that exist now (root and named loggers) also get a
    :class:`RedactingFilter`, for records built by code that bypasses the
    factory. Safe to call more than once.
    """
    global _installed_factory
    loggers = [logging.getLogger()] + [
        item for item in logging.Logger.manager.loggerDict.values()
        if isinstance(item, logging.Logger)
    ]
    for logger in loggers:
        for handler in logger.handlers:
            if not any(isinstance(f, RedactingFilter) for f in handler.filters):
                handler.addFilter(RedactingFilter())

    current = logging.getLogRecordFactory()
    if _installed_factory is not None and current is _installed_factory:
        return

    def factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
        record = current(*args, **kwargs)
        _redact_record(record)
        return record

    _installed_factory = factory
    logging.setLogRecordFactory(factory)
