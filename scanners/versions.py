"""Small, strict version parser and comparator for software-versions (S3-03).

Only the version shapes used by the products in
``scanners.software_versions.PRODUCTS`` are accepted:

* dotted numbers, 1 to 4 parts: ``1.25.3``, ``10.0``, ``6.4.2``;
* OpenSSL letter releases: ``1.1.1f``, ``1.0.2zd`` (letters sort after the
  plain release: ``1.1.1 < 1.1.1a < 1.1.1z < 1.1.1za``);
* pre-releases ``alpha``, ``beta``, ``rc`` with an optional number, written
  ``3.0.0-beta1``, ``4.0.0-rc.2``, ``6.4RC1`` or ``3.0.0alpha`` (a
  pre-release sorts before its release: ``3.0.0-alpha < 3.0.0-beta1 <
  3.0.0-rc1 < 3.0.0``).

Missing parts count as zero (``1.0 == 1.0.0``) and parts are compared as
numbers (``1.10 > 1.9``). Anything else (``1.x``, ``dev``, a part longer than
6 digits, more than 4 parts) raises :class:`InvalidVersion`: an unknown shape
is never guessed.
"""

from __future__ import annotations

import re
from functools import total_ordering
from typing import Optional, Tuple

MAX_PARTS = 4
_PART = r"\d{1,6}"
_VERSION_RE = re.compile(
    rf"^(?P<release>{_PART}(?:\.{_PART}){{0,{MAX_PARTS - 1}}})"
    r"(?:"
    r"(?:[-.]?(?P<pre>alpha|beta|rc)\.?(?P<pre_n>\d{1,4})?)"
    r"|(?P<letters>[a-z]{1,2})"
    r")?$",
    re.IGNORECASE,
)

#: Order of release phases; a plain release is ``final``.
_PHASES = {"alpha": 0, "beta": 1, "rc": 2, "final": 3}


class InvalidVersion(ValueError):
    """The string is not a version this module understands."""


@total_ordering
class Version:
    """A parsed version that compares as described in the module docstring."""

    __slots__ = ("text", "release", "phase", "pre_number", "letters")

    def __init__(self, text: str) -> None:
        if not isinstance(text, str):
            raise InvalidVersion(f"Version must be a string, not {type(text).__name__}")
        match = _VERSION_RE.match(text.strip())
        if not match:
            raise InvalidVersion(f"Unsupported version: {text!r}")
        self.text = text.strip()
        self.release: Tuple[int, ...] = tuple(int(p) for p in match["release"].split("."))
        pre = (match["pre"] or "").lower()
        self.phase = _PHASES[pre] if pre else _PHASES["final"]
        self.pre_number = int(match["pre_n"] or 0)
        self.letters = (match["letters"] or "").lower()

    @property
    def parts(self) -> int:
        """Number of dotted release parts that were written (``10`` -> 1)."""
        return len(self.release)

    @property
    def is_prerelease(self) -> bool:
        return self.phase != _PHASES["final"]

    def _key(self) -> Tuple:
        padded = self.release + (0,) * (MAX_PARTS - len(self.release))
        return (padded, self.phase, self.pre_number, self.letters)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._key() == other._key()

    def __lt__(self, other: "Version") -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self._key() < other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"Version({self.text!r})"

    def __str__(self) -> str:
        return self.text

    def in_branch(self, branch: "Version") -> bool:
        """True if this version starts with ``branch``'s release parts.

        ``7.4.3`` is in branch ``7`` and ``7.4``, not in ``7.3`` or ``8``;
        ``3.10.1`` is not in branch ``3.1``.
        """
        return self.release[: len(branch.release)] == branch.release


def parse_version(text: str) -> Version:
    return Version(text)


def is_valid_version(text: object) -> bool:
    try:
        Version(text)  # type: ignore[arg-type]
    except InvalidVersion:
        return False
    return True


#: Range keys, named after the NVD 2.0 ``cpeMatch`` fields.
RANGE_KEYS = ("exact", "start_including", "start_excluding", "end_including", "end_excluding")


def in_range(version: Version, affected: dict) -> bool:
    """True if ``version`` falls in one affected range from the CVE data.

    ``affected`` is either ``{"exact": "2.4.49"}`` or a combination of at most
    one start bound and at most one end bound (``start_including`` /
    ``start_excluding``, ``end_including`` / ``end_excluding``). The loader
    has already validated the shape.
    """
    exact = affected.get("exact")
    if exact is not None:
        return version == Version(exact)

    def bound(name: str) -> Optional[Version]:
        value = affected.get(name)
        return Version(value) if value is not None else None

    low_in, low_ex = bound("start_including"), bound("start_excluding")
    high_in, high_ex = bound("end_including"), bound("end_excluding")
    if low_in is not None and version < low_in:
        return False
    if low_ex is not None and version <= low_ex:
        return False
    if high_in is not None and version > high_in:
        return False
    if high_ex is not None and version >= high_ex:
        return False
    return True
