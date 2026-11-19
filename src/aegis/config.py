"""Scan configuration with secure defaults and hard ceilings.

Values above the hard ceilings are rejected rather than silently clamped, so a
configuration can never quietly turn the scanner into a load generator.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from . import __version__
from .errors import ConfigError

HARD_LIMITS: dict[str, float] = {
    "requests_per_second": 20.0,
    "max_concurrency": 8,
    "max_requests": 2000,
    "max_response_bytes": 5_000_000,
    "max_redirects": 10,
    "max_crawl_depth": 5,
    "max_urls": 500,
    "max_js_files": 100,
    "total_timeout": 60.0,
    "scan_timeout": 3600.0,
}

DEFAULT_DKIM_SELECTORS: tuple[str, ...] = (
    "default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim", "smtp",
)


@dataclass(frozen=True)
class ScanConfig:
    # --- load / safety limits -------------------------------------------------
    requests_per_second: float = 4.0
    max_concurrency: int = 4
    max_requests: int = 400
    connect_timeout: float = 5.0
    read_timeout: float = 10.0
    total_timeout: float = 20.0
    scan_timeout: float = 900.0
    max_response_bytes: int = 1_000_000
    max_redirects: int = 5
    max_crawl_depth: int = 2
    max_urls: int = 40
    max_js_files: int = 15
    # --- behaviour ---------------------------------------------------------------
    respect_robots_txt: bool = True
    probe_well_known_paths: bool = True
    cors_probe_limit: int = 4
    enabled_modules: frozenset[str] | None = None
    disabled_modules: frozenset[str] = frozenset()
    # --- network -----------------------------------------------------------------
    lab_mode: bool = False
    ca_file: str | None = None
    dns_servers: tuple[str, ...] = ()
    dns_timeout: float = 3.0
    dkim_selectors: tuple[str, ...] = DEFAULT_DKIM_SELECTORS
    user_agent: str = field(default=f"Aegis-Scanner/{__version__} (authorized security assessment)")
    state_dir: str | None = None

    def __post_init__(self) -> None:
        positive = (
            "requests_per_second", "max_concurrency", "max_requests", "connect_timeout", "read_timeout",
            "total_timeout", "scan_timeout", "max_response_bytes", "dns_timeout",
        )
        for name in positive:
            if getattr(self, name) <= 0:
                raise ConfigError(f"{name} must be > 0")
        for name in ("max_redirects", "max_crawl_depth", "max_urls", "max_js_files", "cors_probe_limit"):
            if getattr(self, name) < 0:
                raise ConfigError(f"{name} must be >= 0")
        for name, limit in HARD_LIMITS.items():
            if getattr(self, name) > limit:
                raise ConfigError(f"{name}={getattr(self, name)} exceeds the hard limit of {limit}")
        if "\r" in self.user_agent or "\n" in self.user_agent:
            raise ConfigError("user_agent must not contain line breaks")

    def module_enabled(self, module_id: str) -> bool:
        if module_id in self.disabled_modules:
            return False
        return self.enabled_modules is None or module_id in self.enabled_modules

    def to_public_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for key in ("enabled_modules", "disabled_modules"):
            if d[key] is not None:
                d[key] = sorted(d[key])
        d["dkim_selectors"] = list(self.dkim_selectors)
        d["dns_servers"] = list(self.dns_servers)
        d.pop("state_dir", None)
        d.pop("ca_file", None)
        return d
