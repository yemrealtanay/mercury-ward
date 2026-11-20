"""Helpers shared by the ``verify_domain``, ``scan`` and ``report`` commands.

The CLI is a second front door to the same engine as the web API: every
command acts as one existing, active user (``--user``), goes through the same
policy gate and netguard checks, and writes the same audit trail with the
operator name ``cli:<username>``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from django.contrib.auth import get_user_model
from django.core.management.base import CommandError
from django.core.serializers.json import DjangoJSONEncoder

#: Exit code for a refused request (unknown user, policy, validation).
EXIT_REJECTED = 1
#: Exit code for a scan that was accepted but failed while running, or a
#: verification check that did not succeed.
EXIT_FAILED = 2


def cli_operator(username: str) -> str:
    return f"cli:{username}"


def find_user(username: str | None):
    """Return the active user called ``username`` or ``None``."""
    name = (username or "").strip()
    if not name:
        return None
    User = get_user_model()
    user = User._default_manager.filter(**{User.USERNAME_FIELD: name}).first()
    if user is None or not user.is_active:
        return None
    return user


def require_user(username: str | None):
    """Like :func:`find_user`, but a missing user stops the command."""
    user = find_user(username)
    if user is None:
        raise CommandError(
            f"Unknown or inactive user {(username or '').strip()!r}; nothing was done.",
            returncode=EXIT_REJECTED,
        )
    return user


def dump_json(payload: Any) -> str:
    """Serialise like ``JsonResponse`` does (same encoder), but readable."""
    return json.dumps(payload, cls=DjangoJSONEncoder, indent=2, ensure_ascii=False)


def emit_json(command, payload: Any, output: str | None) -> None:
    """Write ``payload`` to ``output`` (a file path) or to the command's stdout."""
    text = dump_json(payload)
    if output:
        Path(output).write_text(text + "\n", encoding="utf-8")
        command.stderr.write(f"Wrote {output}")
    else:
        command.stdout.write(text)
