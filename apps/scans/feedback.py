"""Findings a user marked as "not applicable" (:class:`FindingFeedback`).

A mark belongs to one user, one target and one finding code. The reports use
:func:`not_applicable_codes` to move those findings into their own section
("Marked as not applicable by the user") and to leave them out of the traffic
light, the counts and the to-do lists. Nothing is deleted: the findings are
still stored and still listed.

Rules:

* Only the owner of a scan can mark its findings (checked by the caller with
  the scan's ``user``; the web view does it).
* Scans without a user (anonymous, the public check) never have marks, so
  the public check has no such feature.
* The note is plain text of at most :data:`FEEDBACK_NOTE_MAX_CHARS`
  characters and is shown only to the user who wrote it.
"""

from __future__ import annotations

from typing import FrozenSet, Iterable, Optional

from .models import FEEDBACK_NOTE_MAX_CHARS, FindingFeedback, Scan

__all__ = ["FEEDBACK_NOTE_MAX_CHARS", "clean_note", "mark", "unmark",
           "not_applicable_codes", "codes_for_scan", "codes_for_scans"]


def clean_note(note: Optional[str]) -> str:
    """Plain text: control characters removed, whitespace folded, length checked.

    Raises ``ValueError`` for a note longer than the limit (after folding).
    """
    text = "".join(ch if ch.isprintable() or ch in "\n\t" else " " for ch in (note or ""))
    text = " ".join(text.split())
    if len(text) > FEEDBACK_NOTE_MAX_CHARS:
        raise ValueError(f"The note can be at most {FEEDBACK_NOTE_MAX_CHARS} characters.")
    return text


def mark(user, target, code: str, note: str = "") -> FindingFeedback:
    """Mark ``code`` on ``target`` as not applicable for ``user`` (or update the note)."""
    row, _ = FindingFeedback.objects.update_or_create(
        user=user, target=target, code=code, defaults={"note": clean_note(note)})
    return row


def unmark(user, target, code: str) -> bool:
    """Remove the mark; ``True`` if there was one."""
    deleted, _ = FindingFeedback.objects.filter(user=user, target=target, code=code).delete()
    return bool(deleted)


def not_applicable_codes(user_id, target_id) -> FrozenSet[str]:
    """Codes ``user_id`` marked on ``target_id``; empty without a user."""
    if user_id is None or target_id is None:
        return frozenset()
    return frozenset(FindingFeedback.objects.filter(user_id=user_id, target_id=target_id)
                     .values_list("code", flat=True))


def codes_for_scan(scan: Scan) -> FrozenSet[str]:
    """The marks of the scan's own user on the scan's target."""
    return not_applicable_codes(scan.user_id, scan.target_id)


def codes_for_scans(scans: Iterable[Scan]) -> FrozenSet[str]:
    """The marks for a group of scans of one target; empty unless one user owns them all."""
    items = list(scans)
    users = {scan.user_id for scan in items}
    targets = {scan.target_id for scan in items}
    if len(users) != 1 or len(targets) != 1:
        return frozenset()
    return not_applicable_codes(users.pop(), targets.pop())
