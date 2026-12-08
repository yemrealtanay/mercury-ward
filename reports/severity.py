"""The one severity scale: technical severity -> plain label and colour.

Every place that shows how serious a finding is reads this module: the
technical and business reports (single scan and combined), the public check
e-mail, the result and scan pages of the web interface (through the
stylesheet :func:`severity_css`, served by ``web:severity-css``) and the
rule-based summary. A finding therefore has the same plain label and the same
colour everywhere, and the technical report shows both names side by side
("Medium · Good to fix").

The plain label comes only from the finding's severity; the explanation
library no longer sets a priority of its own, so the business report can never
call a medium finding "Fix now" while the technical report says "Medium".

Colour is never the only signal: every badge also shows its label. The text
colour of each badge has a contrast ratio of at least 4.5:1 against its
background (checked in ``tests/test_severity_scale.py``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Iterable, Tuple

#: Most severe first, as in every findings list.
SEVERITY_ORDER: Tuple[str, ...] = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class Level:
    severity: str
    label: str        # technical name: "Medium"
    plain: str        # plain label for business owners: "Good to fix"
    color: str        # badge background and border, #rrggbb
    text_color: str   # badge text, #rrggbb

    @property
    def both(self) -> str:
        """Technical and plain name together: ``"Medium · Good to fix"``."""
        return f"{self.label} · {self.plain}"

    def as_dict(self) -> Dict[str, str]:
        return {"severity": self.severity, "label": self.label, "plain": self.plain,
                "both": self.both, "color": self.color, "text_color": self.text_color}


LEVELS: Dict[str, Level] = {
    "critical": Level("critical", "Critical", "Fix now", "#991b1b", "#ffffff"),
    "high": Level("high", "High", "Fix soon", "#c2410c", "#ffffff"),
    "medium": Level("medium", "Medium", "Good to fix", "#a16207", "#ffffff"),
    "low": Level("low", "Low", "Small improvement", "#1d4ed8", "#ffffff"),
    "info": Level("info", "Info", "For information", "#4b5563", "#ffffff"),
}

#: Unknown severities are shown as information, never as more urgent.
DEFAULT_SEVERITY = "info"


def normalise(severity: Any) -> str:
    """``severity`` if it is on the scale, else :data:`DEFAULT_SEVERITY`."""
    return severity if severity in LEVELS else DEFAULT_SEVERITY


def level(severity: Any) -> Level:
    return LEVELS[normalise(severity)]


def rank(severity: Any) -> int:
    """0 for critical ... 4 for info (sort key, most severe first)."""
    return SEVERITY_ORDER.index(normalise(severity))


def plain_label(severity: Any) -> str:
    return level(severity).plain


def legend() -> list:
    """Every level, most severe first, as dicts (for a key in the reports)."""
    return [LEVELS[s].as_dict() for s in SEVERITY_ORDER]


def severity_css(prefix: str = "sev") -> str:
    """CSS for ``.<prefix>-<severity>`` badges and ``.<prefix>-border-<severity>`` borders.

    The reports embed it in their ``<style>``; the web interface links the
    same rules as a stylesheet (its CSP allows no inline style).
    """
    rules = []
    for severity in SEVERITY_ORDER:
        item = LEVELS[severity]
        rules.append(f".{prefix}-{severity} {{ background: {item.color}; color: {item.text_color}; "
                     f"border-color: {item.color}; }}")
        rules.append(f".{prefix}-border-{severity} {{ border-left-color: {item.color}; }}")
    return "\n".join(rules) + "\n"


def most_severe(severities: Iterable[Any]) -> str:
    """The most severe of ``severities`` (:data:`DEFAULT_SEVERITY` for none)."""
    return min((normalise(s) for s in severities), key=SEVERITY_ORDER.index,
               default=DEFAULT_SEVERITY)
