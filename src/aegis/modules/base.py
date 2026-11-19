"""Detection-module interface and registry.

Adding a module = drop a file in ``aegis/modules/`` containing a ``@register``-ed subclass (or expose it
through the ``aegis.modules`` entry-point group in a separate package). No engine changes are needed.
"""
from __future__ import annotations

import importlib
import importlib.metadata
import pkgutil
from abc import ABC, abstractmethod
from typing import ClassVar

from ..context import ScanContext
from ..models import CheckStatus, Confidence, Evidence, Finding, FindingType, Severity, Verification
from ..rules import make_finding

_REGISTRY: dict[str, type[DetectionModule]] = {}


class DetectionModule(ABC):
    id: ClassVar[str]
    name: ClassVar[str]
    description: ClassVar[str]
    order: ClassVar[int] = 50
    # Modules in the same phase run concurrently; phases run in sequence. Phase 1 = gathers data
    # (may send requests), phase 2 = analyses everything captured so far (passive).
    phase: ClassVar[int] = 1

    @abstractmethod
    async def run(self, ctx: ScanContext) -> None:
        """Inspect ``ctx`` and emit findings/check records. Must not raise for ordinary target behaviour."""

    # -- helpers ------------------------------------------------------------------------------
    def find(self, ctx: ScanContext, rule_id: str, url: str, *, evidence: list[Evidence] | None = None,
             component: str = "", severity: Severity | None = None, confidence: Confidence | None = None,
             finding_type: FindingType | None = None, verification: Verification | None = None,
             detail: str = "", scope: str = "", title_suffix: str = "") -> Finding:
        f = make_finding(rule_id, module=self.id, url=url, evidence=evidence, component=component,
                         severity=severity, confidence=confidence, finding_type=finding_type,
                         verification=verification, detail=detail, scope=scope, title_suffix=title_suffix)
        ctx.add_finding(f)
        return f

    def check(self, ctx: ScanContext, check_id: str, name: str, status: CheckStatus, detail: str = "") -> None:
        ctx.record(self.id, check_id, name, status, detail)


def register(cls: type[DetectionModule]) -> type[DetectionModule]:
    for attr in ("id", "name", "description"):
        if not hasattr(cls, attr):
            raise TypeError(f"{cls.__name__} must define class attribute {attr!r}")
    if cls.id in _REGISTRY and _REGISTRY[cls.id] is not cls:
        raise ValueError(f"duplicate module id {cls.id!r}")
    _REGISTRY[cls.id] = cls
    return cls


def unregister(module_id: str) -> None:
    _REGISTRY.pop(module_id, None)


def discover_modules() -> dict[str, type[DetectionModule]]:
    """Import every module in this package and every ``aegis.modules`` entry point."""
    from . import __path__ as pkg_path  # noqa: PLC0415

    for info in pkgutil.iter_modules(pkg_path):
        if info.name != "base":
            importlib.import_module(f"{__package__}.{info.name}")
    for ep in importlib.metadata.entry_points(group="aegis.modules"):
        cls = ep.load()
        if isinstance(cls, type) and issubclass(cls, DetectionModule):
            register(cls)
    return dict(sorted(_REGISTRY.items(), key=lambda kv: (kv[1].order, kv[0])))
