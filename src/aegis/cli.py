"""Command-line front-end. Contains no scanning logic: it builds a config, calls the engine, writes reports."""
from __future__ import annotations

import argparse
import asyncio
import json
import signal
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .audit import configure_logging
from .comparison import ComparisonError, compare_reports, render_comparison_text
from .config import ScanConfig
from .engine import Scanner
from .errors import AegisError, ConfigError, ScanCancelled, SSRFBlocked, TargetError
from .models import ScanStatus, Severity
from .modules.base import discover_modules
from .reporting import FORMATS, write_reports
from .rules import RULES
from .scoring import assess
from .source_audit import audit_source_tree
from .target import parse_target

EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_SCAN_ERROR, EXIT_CANCELLED = 0, 1, 2, 3, 130
_FAIL_ON = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW,
            "info": Severity.INFO}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aegis", description="Non-destructive web security assessment.")
    p.add_argument("--version", action="version", version=f"aegis {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="assess a website you are authorized to test")
    s.add_argument("target", help="URL or hostname, e.g. https://example.com")
    s.add_argument("--format", default=",".join(FORMATS), help="comma-separated: html,json,pdf,sarif (default: all)")
    s.add_argument("--output-dir", type=Path, default=Path("aegis-reports"))
    s.add_argument("--max-urls", type=int, help="maximum pages to crawl")
    s.add_argument("--max-depth", type=int, help="maximum crawl depth")
    s.add_argument("--rps", type=float, help="maximum requests per second (hard limit 20)")
    s.add_argument("--max-requests", type=int, help="total request budget")
    s.add_argument("--concurrency", type=int, help="maximum simultaneous requests")
    s.add_argument("--timeout", type=float, help="overall scan time limit in seconds")
    s.add_argument("--no-robots", action="store_true", help="do not obey robots.txt while crawling")
    s.add_argument("--no-probes", action="store_true", help="skip well-known sensitive-path probes")
    s.add_argument("--modules", help="comma-separated module ids to run (default: all)")
    s.add_argument("--skip-modules", help="comma-separated module ids to skip")
    s.add_argument("--dns-server", action="append", default=[], help="recursive resolver IP (repeatable)")
    s.add_argument("--ca-file", help="extra CA bundle for private PKI")
    s.add_argument("--lab-mode", action="store_true", help="permit loopback/private targets in your own local test environments")
    s.add_argument("--fail-on", default="high", choices=[*_FAIL_ON, "never"],
                   help="exit with status 1 if a finding of at least this severity exists (default: high)")
    s.add_argument("--log-level", default="WARNING")

    c = sub.add_parser("compare", help="compare two JSON reports from the same origin")
    c.add_argument("baseline", type=Path, help="earlier Aegis JSON report")
    c.add_argument("current", type=Path, help="later Aegis JSON report")
    c.add_argument("--format", choices=("text", "json"), default="text")
    c.add_argument("--fail-on", default="high", choices=[*_FAIL_ON, "never"],
                   help="exit with status 1 when a new finding reaches this severity (default: high)")
    c.add_argument("--output", type=Path, help="write comparison to this file instead of stdout")

    a = sub.add_parser("audit", help="inspect local Python/JavaScript source code without executing it")
    a.add_argument("path", type=Path, help="local source directory to audit")
    a.add_argument("--format", default=",".join(FORMATS), help="comma-separated: html,json,pdf,sarif")
    a.add_argument("--output-dir", type=Path, default=Path("aegis-reports"))
    a.add_argument("--max-files", type=int, default=5000, help="maximum source files to inspect")
    a.add_argument("--max-file-bytes", type=int, default=1_000_000, help="skip files larger than this byte limit")
    a.add_argument("--fail-on", default="high", choices=[*_FAIL_ON, "never"],
                   help="exit with status 1 if a finding of at least this severity exists")

    sub.add_parser("modules", help="list detection modules")
    sub.add_parser("rules", help="list every finding rule")
    return p


def _config_from_args(a: argparse.Namespace) -> ScanConfig:
    kw: dict = {"lab_mode": a.lab_mode, "respect_robots_txt": not a.no_robots,
                "probe_well_known_paths": not a.no_probes, "dns_servers": tuple(a.dns_server),
                "ca_file": a.ca_file}
    for arg, key in (("max_urls", "max_urls"), ("max_depth", "max_crawl_depth"), ("rps", "requests_per_second"),
                     ("max_requests", "max_requests"), ("concurrency", "max_concurrency"), ("timeout", "scan_timeout")):
        if getattr(a, arg) is not None:
            kw[key] = getattr(a, arg)
    if a.modules:
        kw["enabled_modules"] = frozenset(x.strip() for x in a.modules.split(",") if x.strip())
    if a.skip_modules:
        kw["disabled_modules"] = frozenset(x.strip() for x in a.skip_modules.split(",") if x.strip())
    return ScanConfig(**kw)


async def _scan(a: argparse.Namespace, cfg: ScanConfig, audit_path: Path):
    scanner = Scanner(cfg, audit_path=audit_path)
    try:
        asyncio.get_running_loop().add_signal_handler(signal.SIGINT, scanner.cancel)
    except (NotImplementedError, RuntimeError):      # e.g. Windows event loops
        pass
    return await scanner.scan(a.target)


def cmd_scan(a: argparse.Namespace) -> int:
    formats = tuple(x.strip().lower() for x in a.format.split(",") if x.strip())
    bad = [f for f in formats if f not in FORMATS]
    if bad:
        print(f"error: unknown format(s): {', '.join(bad)}", file=sys.stderr)
        return EXIT_USAGE
    try:
        cfg = _config_from_args(a)
        known = set(discover_modules())
        unknown = (set(cfg.enabled_modules or ()) | set(cfg.disabled_modules)) - known
        if unknown:
            raise ConfigError(f"unknown module id(s): {', '.join(sorted(unknown))} (available: {', '.join(sorted(known))})")
        target = parse_target(a.target)
    except (ConfigError, TargetError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    configure_logging(a.log_level)
    # Group every scan under its target and a unique UTC timestamp. This keeps
    # reports and the matching audit trail together without overwriting older scans.
    target_folder = "".join(ch if ch.isalnum() or ch in ".-" else "_" for ch in target.host.lower())
    run_folder = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    scan_output_dir = a.output_dir / (target_folder or "target") / run_folder
    scan_output_dir.mkdir(parents=True, exist_ok=True)
    audit_path = scan_output_dir / "aegis-audit.jsonl"
    try:
        result = asyncio.run(_scan(a, cfg, audit_path))
    except SSRFBlocked as exc:
        print(f"error: target refused by the network safety policy: {exc}\n"
              "(loopback/private targets are only allowed with --lab-mode; "
              "link-local, metadata and reserved ranges are never allowed)", file=sys.stderr)
        return EXIT_USAGE
    except (TargetError, ConfigError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except ScanCancelled:
        print("cancelled", file=sys.stderr)
        return EXIT_CANCELLED
    except AegisError as exc:
        print(f"scan error: {exc}", file=sys.stderr)
        return EXIT_SCAN_ERROR

    paths = write_reports(result, scan_output_dir, formats)
    assessment = assess(result.findings, result.status, result.checks, bool(result.stats.get("budget_exhausted")))
    print(f"Target:      {result.target}")
    print(f"Status:      {result.status.value}" + (f" ({result.error})" if result.error else ""))
    print(f"Assessment:  {assessment.headline}")
    print("Findings:    " + ", ".join(f"{n} {s}" for s, n in assessment.by_severity.items() if n) if result.findings else "Findings:    none")
    print(f"Requests:    {result.stats['requests_sent']}")
    for fmt, path in paths.items():
        print(f"Report ({fmt}): {path}")
    print(f"Audit log:   {audit_path}")
    if result.status == ScanStatus.FAILED:
        return EXIT_SCAN_ERROR
    if result.status == ScanStatus.CANCELLED:
        return EXIT_CANCELLED
    if a.fail_on != "never" and any(f.severity.rank >= _FAIL_ON[a.fail_on].rank for f in result.findings):
        return EXIT_FINDINGS
    return EXIT_OK



def cmd_audit(a: argparse.Namespace) -> int:
    formats = tuple(x.strip().lower() for x in a.format.split(",") if x.strip())
    bad = [f for f in formats if f not in FORMATS]
    if bad:
        print(f"error: unknown format(s): {', '.join(bad)}", file=sys.stderr)
        return EXIT_USAGE
    try:
        result = audit_source_tree(a.path, max_files=a.max_files, max_file_bytes=a.max_file_bytes)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    run_folder = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    output_dir = a.output_dir / "source-audit" / run_folder
    try:
        paths = write_reports(result, output_dir, formats)
    except (OSError, ValueError) as exc:
        print(f"error: cannot write source audit report: {exc}", file=sys.stderr)
        return EXIT_SCAN_ERROR

    assessment = assess(result.findings, result.status, result.checks,
                        bool(result.stats.get("budget_exhausted")))
    print(f"Source:      {a.path.expanduser().resolve()}")
    print(f"Status:      {result.status.value}")
    print(f"Assessment:  {assessment.headline}")
    print(f"Files:       {result.stats['source_files_examined']} examined; "
          f"{result.stats['source_files_skipped_large']} oversized file(s) skipped")
    print(f"Findings:    {len(result.findings)}")
    for fmt, path in paths.items():
        print(f"Report ({fmt}): {path}")
    if a.fail_on != "never" and any(
        f.severity.rank >= _FAIL_ON[a.fail_on].rank for f in result.findings
    ):
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_compare(a: argparse.Namespace) -> int:
    try:
        comparison = compare_reports(a.baseline, a.current)
    except ComparisonError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    rendered = (json.dumps(comparison, indent=2, ensure_ascii=False) + "\n"
                if a.format == "json" else render_comparison_text(comparison) + "\n")
    gate_failed = a.fail_on != "never" and any(
        Severity(item["severity"]).rank >= _FAIL_ON[a.fail_on].rank
        for item in comparison["new_findings"]
    )
    if a.output is None:
        print(rendered, end="")
        return EXIT_FINDINGS if gate_failed else EXIT_OK
    try:
        output_path = a.output.resolve()
        if output_path in {a.baseline.resolve(), a.current.resolve()}:
            raise OSError("output path must not overwrite either input report")
        a.output.parent.mkdir(parents=True, exist_ok=True)
        a.output.write_text(rendered, encoding="utf-8")
        try:
            a.output.chmod(0o600)
        except OSError:
            pass
    except OSError as exc:
        print(f"error: cannot write comparison report: {exc}", file=sys.stderr)
        return EXIT_SCAN_ERROR
    print(f"Comparison ({a.format}): {a.output}")
    return EXIT_FINDINGS if gate_failed else EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "compare":
        return cmd_compare(args)
    if args.command == "audit":
        return cmd_audit(args)
    if args.command == "modules":
        for mid, cls in discover_modules().items():
            print(f"{mid:14} {cls.name} - {cls.description}")
        return EXIT_OK
    if args.command == "rules":
        for rid, r in RULES.items():
            print(f"{rid}  {r.severity.value:13} {r.title}")
        return EXIT_OK
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())
