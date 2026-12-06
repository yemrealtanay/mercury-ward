"""Links in e-mails point only to our own site (``PUBLIC_SITE_URL``).

Same rule as Iceberg's V1 (``PUBLIC_URL``): a shared hosting name such as
``*.up.railway.app`` is never used in an e-mail, because mail filters treat
links to shared domains as a spam or phishing signal. Without a usable
``PUBLIC_SITE_URL`` no confirmation link can be sent, so the form says the
check is not available.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from django.conf import settings

#: Shared hosting domains never used in links.
SHARED_HOST_SUFFIXES = ("railway.app", "up.railway.app", "railway.internal")


def _is_shared(host: str) -> bool:
    return any(host == s or host.endswith("." + s) for s in SHARED_HOST_SUFFIXES)


def site_url() -> str:
    """``scheme://host[:port]`` of our own site, or ``""`` if not configured or not allowed."""
    return checked_base(getattr(settings, "PUBLIC_SITE_URL", ""))


def checked_base(value) -> str:
    """``value`` as ``scheme://host[:port]`` if it is a usable own address, else ``""``.

    https only (http too with DEBUG), no path, query, credentials or shared
    hosting name. Used for ``PUBLIC_SITE_URL`` and ``WEB_BASE_URL``.
    """
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return ""
    allowed = ("https", "http") if settings.DEBUG else ("https",)
    if parts.scheme not in allowed or not host or "@" in parts.netloc:
        return ""
    if parts.path not in ("", "/") or parts.query or parts.fragment or _is_shared(host):
        return ""
    netloc = host if port is None else f"{host}:{port}"
    return f"{parts.scheme}://{netloc}"


def site_host() -> str:
    base = site_url()
    return (urlsplit(base).hostname or "") if base else ""


def own_link(path: str) -> str:
    """Absolute link to ``path`` on our site, or ``""`` when no site URL is usable."""
    base = site_url()
    if not base:
        return ""
    return base + "/" + path.lstrip("/")


def web_link(path: str) -> str:
    """Absolute link into the web interface (``WEB_BASE_URL``), or ``""``.

    Monitoring and "verified" e-mails (W-06, W-07) use it; the same rule as
    :func:`own_link`, so a ``*.up.railway.app`` address is never linked.
    """
    base = checked_base(getattr(settings, "WEB_BASE_URL", ""))
    if not base:
        return ""
    return base + "/" + path.lstrip("/")
