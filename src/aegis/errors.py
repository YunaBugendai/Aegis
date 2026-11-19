"""Exception hierarchy. Every failure the scanner can hit maps to one of these."""
from __future__ import annotations


class AegisError(Exception):
    """Base class for all scanner errors."""


class ConfigError(AegisError):
    """Invalid or unsafe configuration."""


class TargetError(AegisError):
    """The supplied target could not be parsed or is not acceptable."""


class AuthorizationError(AegisError):
    """Ownership/authorization of the target could not be established."""


class ScopeViolation(AegisError):
    """A request would leave the authorized scope."""


class SSRFBlocked(ScopeViolation):
    """A destination resolved to an address the scanner refuses to contact."""


class RequestBudgetExceeded(AegisError):
    """The per-scan request budget has been used up."""


class ScanCancelled(AegisError):
    """The scan was cancelled by the operator."""


class HttpError(AegisError):
    """A request failed. ``kind`` is a stable machine-readable category."""

    def __init__(self, kind: str, message: str, url: str = "") -> None:
        super().__init__(f"{kind}: {message}" + (f" ({url})" if url else ""))
        self.kind = kind
        self.message = message
        self.url = url
