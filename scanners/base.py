"""Scanner plugin contract.

Every scanner is a subclass of :class:`BaseScanner` that declares a unique
``slug``, a human readable ``name``, the target kinds it supports, and
implements :meth:`run`. Scanners return plain dataclasses rather than ORM
objects so the scanning logic stays testable without a database.
"""

from __future__ import annotations

import abc
import functools
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Sequence

from apps.scans.models import Finding


#: ``<scanner-slug>.<short-kebab-name>``, both parts lower-case kebab-case.
FINDING_CODE_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*\.[a-z0-9]+(?:-[a-z0-9]+)*$")
FINDING_CODE_MAX_LENGTH = 100


class ScannerValidationError(ValueError):
    """Raised when a scanner refuses the target it was handed."""


class ScannerRunError(RuntimeError):
    """Raised when a scanner could not complete its run (network, etc.).

    ``checks_skipped`` (optional, same shape as ``ScanResult.checks_skipped``)
    says which checks did not run and why; the worker stores it as the
    failed scan's coverage, so the report can say what was not checked.
    """

    def __init__(self, *args: Any, checks_skipped: Sequence[Mapping[str, str]] = ()) -> None:
        super().__init__(*args)
        self.checks_skipped = [dict(item) for item in checks_skipped]


@dataclass
class FindingData:
    """A finding produced by a scanner, before it is persisted."""

    severity: str
    title: str
    description: str = ""
    location: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    #: Stable identifier ``<scanner-slug>.<short-kebab-name>`` listed in the
    #: scanner module's ``FINDING_CODES``. Report texts are looked up by it in
    #: ``explanations/findings.yaml``. Every real scanner sets it; it is only
    #: optional so test stubs and legacy rows stay valid.
    code: str = ""

    def __post_init__(self) -> None:
        if self.severity not in dict(Finding.Severity.choices):
            raise ValueError(f"Unknown severity: {self.severity!r}")
        self.title = (self.title or "").strip()[:255]
        if not self.title:
            raise ValueError("FindingData.title must not be empty")
        self.evidence = dict(self.evidence or {})
        self.code = (self.code or "").strip()
        if self.code and (
            len(self.code) > FINDING_CODE_MAX_LENGTH or not FINDING_CODE_RE.match(self.code)
        ):
            raise ValueError(f"Invalid finding code: {self.code!r}")


@dataclass
class ScanResult:
    """Everything a scanner produced for one run.

    ``checks_run`` and ``checks_skipped`` form the coverage section required by
    the project rules: a report must state what was checked and what was not
    (and why), so nothing unchecked is ever presented as "clean".
    """

    findings: List[FindingData] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    checks_run: List[str] = field(default_factory=list)
    checks_skipped: List[Dict[str, str]] = field(default_factory=list)
    #: Optional list of discovered assets (dicts) produced by the scanner.
    #: The worker persists these as DiscoveredAsset rows when present.
    assets: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def coverage(self) -> Dict[str, Any]:
        return {
            "checks_run": list(self.checks_run),
            "checks_skipped": [dict(item) for item in self.checks_skipped],
        }

    def __len__(self) -> int:
        return len(self.findings)


class BaseScanner(abc.ABC):
    """Abstract base class for all Mercuryward scanners."""

    #: Stable identifier stored on ``Scan.scanner`` and used by the registry.
    slug: str = ""
    #: Human readable name shown in the UI/admin.
    name: str = ""
    #: Target kinds (``Target.Kind`` values) this scanner accepts.
    target_kinds: Sequence[str] = ()
    #: Active scanners send probing traffic beyond what a normal visitor would.
    #: They only run when ACTIVE_SCANS_ENABLED is True and the target is
    #: verified. Passive scanners (default) may run on any public target.
    is_active: bool = False
    #: Browser scanners load the page in Chromium (scanners/browser.py). Where
    #: they run is set by BROWSER_SCANS (settings): in the worker, on the
    #: browser service (apps/browserd), or nowhere.
    uses_browser: bool = False

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if not cls.slug:
            raise ValueError(f"{cls.__name__} must define a non-empty `slug`")
        # Active scanners: run() always executes inside
        # netguard.active_scan_scope(<target host>), so every safe_get,
        # public_addresses and connect_order it makes (directly or via
        # self.fetch) is limited to the verified target host, no matter which
        # entry point (worker, CLI, shell, tests) calls run().
        run = getattr(cls, "run", None)
        if (cls.is_active and run is not None
                and not getattr(run, "__isabstractmethod__", False)
                and not getattr(run, "_mw_active_scope", False)):
            cls.run = _with_active_scope(run)

    def fetch(self, url: str, **kwargs: Any):
        """GET ``url`` through ``netguard.safe_get``.

        Active scanners always get ``same_host_only=True`` (a redirect to any
        other host, subdomains included, raises ``ScannerRunError``); passive
        scanners keep the default (other public hosts allowed).
        """
        from . import netguard

        if self.is_active:
            if kwargs.get("same_host_only") is False:
                raise ScannerRunError("Active scanners may only follow same-host redirects.")
            kwargs["same_host_only"] = True
        return netguard.safe_get(url, **kwargs)

    @abc.abstractmethod
    def validate(self, target) -> None:
        """Raise :class:`ScannerValidationError` if ``target`` is unusable."""

    @abc.abstractmethod
    def run(self, target, *, scan=None) -> ScanResult:
        """Execute the scan and return a :class:`ScanResult`."""

    def supports(self, kind: str) -> bool:
        return kind in self.target_kinds

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"<{self.__class__.__name__} slug={self.slug!r}>"


def scan_target_host(target) -> str:
    """Normalised hostname an active scan of ``target`` is limited to.

    Same rule as the policy gate (``apps.scans.policy.target_hostname``):
    domain and URL targets give their exact hostname, anything else gives
    ``""``, which makes the active scope refuse all network access. A plain
    string (tests, shell) is read as a hostname or URL.
    """
    if isinstance(target, str):
        from apps.scans.models import normalize_hostname

        return normalize_hostname(target)
    from apps.scans.policy import target_hostname

    return target_hostname(target)


def _with_active_scope(run):
    """Wrap an active scanner's ``run`` in ``netguard.active_scan_scope()``."""

    @functools.wraps(run)
    def scoped_run(self, target, *args: Any, **kwargs: Any):
        from . import netguard

        with netguard.active_scan_scope(scan_target_host(target)):
            return run(self, target, *args, **kwargs)

    scoped_run._mw_active_scope = True  # type: ignore[attr-defined]
    return scoped_run


def coerce_headers(headers: Mapping[str, str]) -> Dict[str, str]:
    """Return a case-insensitive header mapping with lower-cased keys.

    ``requests``/``urllib`` header mappings are already case-insensitive, but
    tests (and JSON round-trips) are not, so normalise explicitly.
    """
    return {str(k).lower(): "" if v is None else str(v) for k, v in headers.items()}
