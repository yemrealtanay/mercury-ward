"""The client's IP address for rate limits (W-05).

Without a proxy in front, ``REMOTE_ADDR`` is the client. Behind a proxy
(Railway's edge, a load balancer) every request comes from the proxy, and
the client's address is in ``X-Forwarded-For``. That header is written by
whoever sends the request, so only the entries added by our own proxies can
be trusted: ``WEB_TRUSTED_PROXY_HOPS`` says how many proxies stand in front
of the app, and the address is taken that many entries from the **right**
end of the header (each proxy appends the address it received the request
from). Entries further left are chosen by the client and ignored.

``WEB_TRUSTED_PROXY_HOPS = 0`` (default) ignores the header completely. Set
it only when every request really passes through that many proxies that
append to the header; otherwise clients could choose their own address.

The value is used only as part of a hashed counter key; it is never stored or
logged. IPv6 addresses are counted per /64 network, because one connection
usually gets a whole /64 and could rotate addresses inside it.
"""

from __future__ import annotations

import ipaddress

from django.conf import settings

UNKNOWN = "unknown"


def trusted_hops() -> int:
    return max(0, int(getattr(settings, "WEB_TRUSTED_PROXY_HOPS", 0)))


def _parse(value: str):
    text = (value or "").strip()
    if text.startswith("[") and "]" in text:  # "[2001:db8::1]:443"
        text = text[1:text.index("]")]
    elif text.count(":") == 1:  # "203.0.113.7:51234"
        text = text.split(":", 1)[0]
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def client_ip(request) -> str:
    """The address to count limits against (``"unknown"`` if there is none)."""
    address = _parse(request.META.get("REMOTE_ADDR", ""))
    hops = trusted_hops()
    if hops:
        entries = [e for e in request.META.get("HTTP_X_FORWARDED_FOR", "").split(",")
                   if e.strip()]
        if len(entries) >= hops:
            forwarded = _parse(entries[-hops])
            if forwarded is not None:
                address = forwarded
    if address is None:
        return UNKNOWN
    if address.version == 6:
        if address.ipv4_mapped is not None:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)
