"""Local known-vulnerability data for the software-versions scanner (S3-03).

The data lives in ``scanners/data/cve/cve-data.json`` and is read from disk
only. Nothing here makes a network request: the file is produced offline by
the maintainer with ``manage.py update_cve_data`` (NVD API 2.0 + CISA KEV),
which the scanner and the worker never call. Neither the target nor the
software found on it is ever sent to any outside service.

The file is untrusted input as far as this module is concerned: its size is
capped and every field is checked before use. Any problem raises
:class:`CveDataError`, which the scanner turns into a failed scan instead of
reporting unchecked software as clean.

Schema (``schema_version`` 1)::

    {
      "schema_version": 1,
      "generated_at": "2026-11-29",          # date the data was taken
      "seed_data": true,                      # hand-made sample, not a full export
      "sources": [{"name": "...", "url": "https://...", "note": "..."}],
      "products": {
        "<product id from software_versions.PRODUCTS>": {
          "vulnerabilities": [
            {"cve": "CVE-2021-41773", "cvss": 7.5, "cvss_version": "3.1",
             "kev": true,
             "affected": [{"exact": "2.4.49"},
                          {"start_including": "2.4.0", "end_excluding": "2.4.60"}]}
          ],
          "unsupported_branches": [
            {"branch": "7", "since": "2022-11-28", "source": "https://..."}
          ]
        }
      }
    }
"""

from __future__ import annotations

import datetime as _dt
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .versions import RANGE_KEYS, InvalidVersion, Version

DATA_DIR = Path(__file__).resolve().parent / "data" / "cve"
DEFAULT_PATH = DATA_DIR / "cve-data.json"
SCHEMA_VERSION = 1

#: Upper bounds for an untrusted file.
MAX_FILE_BYTES = 20 * 1024 * 1024
MAX_VULNS_PER_PRODUCT = 20_000
MAX_RANGES_PER_VULN = 1000
MAX_BRANCHES_PER_PRODUCT = 50

CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CVSS_VERSIONS = {"2.0", "3.0", "3.1", "4.0"}


class CveDataError(ValueError):
    """The CVE data file is missing, too large or does not match the schema."""


@dataclass(frozen=True)
class Vulnerability:
    cve: str
    cvss: Optional[float]
    cvss_version: Optional[str]
    kev: bool
    affected: Tuple[Dict[str, str], ...]


@dataclass(frozen=True)
class UnsupportedBranch:
    branch: Version
    since: str
    source: str


@dataclass
class ProductData:
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    unsupported_branches: List[UnsupportedBranch] = field(default_factory=list)


@dataclass
class CveData:
    generated_at: str
    seed_data: bool
    products: Dict[str, ProductData]
    sources: List[Dict[str, str]] = field(default_factory=list)

    def product(self, product_id: str) -> Optional[ProductData]:
        return self.products.get(product_id)


def _fail(where: str, problem: str) -> None:
    raise CveDataError(f"CVE data: {where}: {problem}")


def _date(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _DATE_RE.match(value):
        _fail(where, "must be a YYYY-MM-DD date")
    try:
        _dt.date.fromisoformat(value)
    except ValueError:
        _fail(where, "is not a real date")
    return value


def _https(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.startswith("https://") or len(value) > 500:
        _fail(where, "must be an https:// URL")
    return value


def _version(value: Any, where: str) -> str:
    if not isinstance(value, str):
        _fail(where, "version must be a string")
    try:
        Version(value)
    except InvalidVersion:
        _fail(where, f"unsupported version {value[:40]!r}")
    return value


def _range(item: Any, where: str) -> Dict[str, str]:
    if not isinstance(item, dict) or not item:
        _fail(where, "must be a non-empty object")
    unknown = set(item) - set(RANGE_KEYS)
    if unknown:
        _fail(where, f"unknown keys {sorted(unknown)}")
    if "exact" in item and len(item) != 1:
        _fail(where, "'exact' cannot be combined with bounds")
    if "start_including" in item and "start_excluding" in item:
        _fail(where, "two start bounds")
    if "end_including" in item and "end_excluding" in item:
        _fail(where, "two end bounds")
    return {key: _version(value, f"{where}.{key}") for key, value in item.items()}


def _vulnerability(item: Any, where: str) -> Vulnerability:
    if not isinstance(item, dict):
        _fail(where, "must be an object")
    allowed = {"cve", "cvss", "cvss_version", "kev", "affected"}
    if set(item) - allowed:
        _fail(where, f"unknown keys {sorted(set(item) - allowed)}")
    cve = item.get("cve")
    if not isinstance(cve, str) or not CVE_ID_RE.match(cve):
        _fail(where, "bad or missing 'cve' id")
    cvss = item.get("cvss")
    if cvss is not None:
        if isinstance(cvss, bool) or not isinstance(cvss, (int, float)) or not 0 <= cvss <= 10:
            _fail(f"{where} ({cve})", "'cvss' must be a number from 0 to 10 or null")
        cvss = float(cvss)
    cvss_version = item.get("cvss_version")
    if cvss_version is not None and cvss_version not in _CVSS_VERSIONS:
        _fail(f"{where} ({cve})", "bad 'cvss_version'")
    kev = item.get("kev")
    if not isinstance(kev, bool):
        _fail(f"{where} ({cve})", "'kev' must be true or false")
    affected = item.get("affected")
    if not isinstance(affected, list) or not affected or len(affected) > MAX_RANGES_PER_VULN:
        _fail(f"{where} ({cve})", "'affected' must be a non-empty list")
    ranges = tuple(_range(r, f"{where} ({cve}).affected[{i}]") for i, r in enumerate(affected))
    return Vulnerability(cve=cve, cvss=cvss, cvss_version=cvss_version, kev=kev,
                         affected=ranges)


def _branch(item: Any, where: str) -> UnsupportedBranch:
    if not isinstance(item, dict) or set(item) != {"branch", "since", "source"}:
        _fail(where, "must have exactly 'branch', 'since' and 'source'")
    branch = item["branch"]
    if not isinstance(branch, str) or not re.fullmatch(r"\d{1,6}(?:\.\d{1,6}){0,2}", branch):
        _fail(where, "'branch' must be like '7' or '8.1'")
    return UnsupportedBranch(branch=Version(branch), since=_date(item["since"], f"{where}.since"),
                             source=_https(item["source"], f"{where}.source"))


def parse_cve_data(data: Any, *, known_products=None) -> CveData:
    """Validate an already-decoded document and return :class:`CveData`."""
    if known_products is None:
        from .software_versions import PRODUCTS

        known_products = set(PRODUCTS)
    if not isinstance(data, dict):
        _fail("top level", "must be an object")
    if data.get("schema_version") != SCHEMA_VERSION:
        _fail("schema_version", f"must be {SCHEMA_VERSION}")
    generated_at = _date(data.get("generated_at"), "generated_at")
    seed = data.get("seed_data")
    if not isinstance(seed, bool):
        _fail("seed_data", "must be true or false")
    sources = data.get("sources", [])
    if not isinstance(sources, list) or len(sources) > 20:
        _fail("sources", "must be a short list")
    clean_sources = []
    for i, src in enumerate(sources):
        if not isinstance(src, dict) or not isinstance(src.get("name"), str):
            _fail(f"sources[{i}]", "needs a 'name'")
        clean_sources.append({"name": src["name"][:200],
                              "url": _https(src.get("url"), f"sources[{i}].url"),
                              "note": str(src.get("note", ""))[:1000]})
    products = data.get("products")
    if not isinstance(products, dict):
        _fail("products", "must be an object")
    parsed: Dict[str, ProductData] = {}
    for product_id, entry in products.items():
        where = f"products.{product_id}"
        if product_id not in known_products:
            _fail(where, "unknown product (not in software_versions.PRODUCTS)")
        if not isinstance(entry, dict) or set(entry) - {"vulnerabilities", "unsupported_branches"}:
            _fail(where, "must be an object with 'vulnerabilities' / 'unsupported_branches'")
        vulns = entry.get("vulnerabilities", [])
        branches = entry.get("unsupported_branches", [])
        if not isinstance(vulns, list) or len(vulns) > MAX_VULNS_PER_PRODUCT:
            _fail(f"{where}.vulnerabilities", "must be a list (size limit)")
        if not isinstance(branches, list) or len(branches) > MAX_BRANCHES_PER_PRODUCT:
            _fail(f"{where}.unsupported_branches", "must be a list (size limit)")
        parsed[product_id] = ProductData(
            vulnerabilities=[_vulnerability(v, f"{where}.vulnerabilities[{i}]")
                             for i, v in enumerate(vulns)],
            unsupported_branches=[_branch(b, f"{where}.unsupported_branches[{i}]")
                                  for i, b in enumerate(branches)],
        )
    return CveData(generated_at=generated_at, seed_data=seed, products=parsed,
                   sources=clean_sources)


def load_cve_data(path: Optional[Path] = None) -> CveData:
    """Read and validate the data file (cached per path and modification time)."""
    path = Path(path or DEFAULT_PATH)
    try:
        stat = path.stat()
    except OSError as exc:
        raise CveDataError(f"CVE data file {path.name} cannot be read: {exc.strerror}") from exc
    return _load_cached(str(path), stat.st_mtime_ns, stat.st_size)


@lru_cache(maxsize=4)
def _load_cached(path: str, _mtime_ns: int, size: int) -> CveData:
    name = Path(path).name
    if size > MAX_FILE_BYTES:
        raise CveDataError(f"CVE data file {name} is larger than {MAX_FILE_BYTES} bytes")
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise CveDataError(f"CVE data file {name} cannot be read: {exc.strerror}") from exc
    if len(raw) > MAX_FILE_BYTES:
        raise CveDataError(f"CVE data file {name} is larger than {MAX_FILE_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CveDataError(f"CVE data file {name} is not valid JSON: {exc}") from exc
    return parse_cve_data(data)


def clear_cache() -> None:
    """Drop cached data (tests and update_cve_data)."""
    _load_cached.cache_clear()
