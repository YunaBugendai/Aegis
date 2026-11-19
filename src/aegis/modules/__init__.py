"""Detection modules. See :mod:`aegis.modules.base` for how to add one."""
from .base import DetectionModule, discover_modules, register

__all__ = ["DetectionModule", "discover_modules", "register"]
