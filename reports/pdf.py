"""HTML -> PDF with WeasyPrint, without any network access.

The report HTML is self-contained, so the PDF renderer never needs to fetch
anything. To make that a guarantee rather than an assumption, every URL
WeasyPrint would load (images, stylesheets, fonts, ``@import``, also
``file:`` and ``data:``) goes to :func:`refuse_fetch`, which raises; there is
no base URL either. Links (``<a href>``) are only written into the PDF, never
followed.
"""

from __future__ import annotations

import logging

# WeasyPrint logs every rendering step at INFO and fontTools logs font
# subsetting details; keep only their warnings.
logging.getLogger("weasyprint.progress").setLevel(logging.WARNING)
logging.getLogger("fontTools").setLevel(logging.WARNING)


class ReportFetchBlocked(RuntimeError):
    """The PDF renderer tried to load an external resource."""


def refuse_fetch(url, *args, **kwargs):
    raise ReportFetchBlocked(f"Report rendering does not load external resources ({url!r}).")


def _no_fetch_fetcher():
    # Imported lazily: WeasyPrint needs Pango from the Docker image.
    from weasyprint.urls import URLFetcher

    class NoFetchURLFetcher(URLFetcher):
        """URLFetcher whose ``fetch`` never opens anything."""

        def fetch(self, url, headers=None):
            return refuse_fetch(url)

    # No protocol allowed, no redirects; fetch() refuses before any of it.
    return NoFetchURLFetcher(allowed_protocols=(), allow_redirects=False, timeout=1)


def html_to_pdf(html: str) -> bytes:
    from weasyprint import HTML

    return HTML(string=html, base_url=None, url_fetcher=_no_fetch_fetcher()).write_pdf()
