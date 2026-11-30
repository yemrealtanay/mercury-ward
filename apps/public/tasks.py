"""Background work of the public check.

:func:`watch_public_request` looks at a confirmed request every
``PUBLIC_WATCH_SECONDS`` (default 30) and sends the result e-mail once every
scan has finished or ``PUBLIC_SCAN_TIMEOUT_MINUTES`` (default 30) are over.
If the task is lost (broker restart), the maintenance task
(:mod:`apps.public.maintenance`, every 15 minutes) sends it instead.
"""

from __future__ import annotations

import logging

from celery import shared_task
from django.conf import settings
from django.db import transaction

logger = logging.getLogger("apps.public")


def watch_seconds() -> int:
    return max(5, int(getattr(settings, "PUBLIC_WATCH_SECONDS", 30)))


@shared_task
def watch_public_request(request_id: str) -> str:
    from .models import PublicScanRequest
    from .service import finalize, is_due

    req = PublicScanRequest.objects.filter(pk=request_id).first()
    if req is None or req.status != PublicScanRequest.Status.SCANNING:
        return "done"
    if is_due(req):
        return finalize(req.pk)
    schedule_watch(req.pk)
    return "waiting"


def schedule_watch(request_id, *, immediately: bool = False) -> None:
    """Queue the next look at ``request_id`` once the current transaction commits."""
    countdown = 0 if immediately else watch_seconds()

    def _send():
        try:
            watch_public_request.apply_async((str(request_id),), countdown=countdown)
        except Exception as exc:  # noqa: BLE001 - maintenance picks the request up later
            logger.warning("public check %s: watch task could not be queued (%s)",
                           request_id, type(exc).__name__)

    transaction.on_commit(_send)
