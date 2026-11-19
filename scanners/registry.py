"""A tiny registry so scanners can be referenced by slug from the API/worker."""

from __future__ import annotations

from typing import Dict, Iterable, List, Type

from .base import BaseScanner


class ScannerRegistry:
    """Holds scanner classes keyed by their slug."""

    def __init__(self) -> None:
        self._scanners: Dict[str, Type[BaseScanner]] = {}

    def register(self, scanner_cls: Type[BaseScanner]) -> Type[BaseScanner]:
        """Register a scanner class. Usable directly or as a decorator."""
        if not isinstance(scanner_cls, type) or not issubclass(scanner_cls, BaseScanner):
            raise TypeError("register() expects a BaseScanner subclass")
        slug = scanner_cls.slug
        if not slug:
            raise ValueError(f"{scanner_cls.__name__} has an empty slug")
        existing = self._scanners.get(slug)
        if existing is not None and existing is not scanner_cls:
            raise ValueError(
                f"Scanner slug {slug!r} is already registered by {existing.__name__}"
            )
        self._scanners[slug] = scanner_cls
        return scanner_cls

    def unregister(self, slug: str) -> None:
        self._scanners.pop(slug, None)

    def get(self, slug: str) -> Type[BaseScanner]:
        try:
            return self._scanners[slug]
        except KeyError as exc:
            raise KeyError(f"Unknown scanner: {slug!r}") from exc

    def has(self, slug: str) -> bool:
        return slug in self._scanners

    def all(self) -> List[Type[BaseScanner]]:
        return sorted(self._scanners.values(), key=lambda cls: cls.slug)

    def slugs(self) -> List[str]:
        return [cls.slug for cls in self.all()]

    def __contains__(self, slug: object) -> bool:
        return slug in self._scanners

    def __iter__(self) -> Iterable[Type[BaseScanner]]:
        return iter(self.all())

    def __len__(self) -> int:
        return len(self._scanners)


#: Process-wide registry used by the API and the Celery worker.
scanners = ScannerRegistry()
