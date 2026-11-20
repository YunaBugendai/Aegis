"""Bounded, non-executing static analysis of local Python and JavaScript source trees.

This is a heuristic review aid, not malware classification. It never imports, executes,
downloads or modifies inspected project files. Evidence intentionally excludes source snippets.
"""
from __future__ import annotations

import ast
import os
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from collections.abc import Iterable

from .models import (
    CheckRecord, CheckStatus, Confidence, Evidence, ScanResult, ScanStatus,
)
from .rules import make_finding
from .secrets_scan import find_secrets

_SOURCE_SUFFIXES = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "dist", "build", ".next", ".nuxt", "coverage",
}
_DYNAMIC_CALLS = {"eval", "exec", "compile", "builtins.eval", "builtins.exec"}
_REMOTE_CALLS = (
    "requests.get", "requests.post", "requests.request",
    "httpx.get", "httpx.post", "httpx.request",
    "urllib.request.urlopen", "urlopen",
    "aiohttp.get", "aiohttp.request",
)
_DESERIALIZE_CALLS = {
    "pickle.load", "pickle.loads", "dill.load", "dill.loads",
    "marshal.load", "marshal.loads",
}
_SHELL_CALLS = {"os.system", "os.popen", "commands.getoutput"}
_PERSISTENCE_MARKER = re.compile(
    r"(?i)(CurrentVersion\\Run(?:Once)?|Start Menu\\Programs\\Startup|"
    r"/Library/LaunchAgents|/Library/LaunchDaemons|/etc/cron\.d|crontab)"
)
_JS_DYNAMIC = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\(|Function\s*\()")
_JS_REMOTE = re.compile(r"\b(?:fetch\s*\(|XMLHttpRequest\b|axios\.(?:get|post)\s*\(|"
                        r"\$\.(?:get|post)\s*\(|WebSocket\s*\()")
_JS_COMMENTS = re.compile(r"/\*.*?\*/|^[ \t]*//[^\r\n]*$", re.DOTALL | re.MULTILINE)


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _calls(tree: ast.AST) -> list[ast.Call]:
    return sorted((n for n in ast.walk(tree) if isinstance(n, ast.Call)),
                  key=lambda n: getattr(n, "lineno", 0))


def _contains_remote_call(node: ast.AST) -> bool:
    return any(_call_name(n.func) in _REMOTE_CALLS for n in ast.walk(node) if isinstance(n, ast.Call))


def _names_in(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _assignment_names(target: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}


def _has_keyword_true(call: ast.Call, key: str) -> bool:
    return any(k.arg == key and isinstance(k.value, ast.Constant) and k.value.value is True
               for k in call.keywords)


def _is_unsafe_yaml(call: ast.Call) -> bool:
    name = _call_name(call.func)
    if name not in {"yaml.load", "yaml.unsafe_load"}:
        return False
    if name == "yaml.unsafe_load":
        return True
    loader = next((k.value for k in call.keywords if k.arg == "Loader"), None)
    if loader is None:
        return True
    loader_name = _call_name(loader)
    return not loader_name.endswith(("SafeLoader", "CSafeLoader"))


def _line_evidence(relative: str, lines: Iterable[int]) -> list[Evidence]:
    unique = sorted(set(int(n) for n in lines if n > 0))
    return [
        Evidence.of("File", relative, 300),
        Evidence.of("Line(s)", ", ".join(str(n) for n in unique[:8]) or "not available"),
    ]


def _make_finding(rule_id: str, root: Path, file_path: Path, relative: str,
                  lines: Iterable[int], note: str, confidence: Confidence | None = None,
                  extra_evidence: list[Evidence] | None = None) -> object:
    uri = file_path.resolve().as_uri()
    return make_finding(
        rule_id,
        module="source_audit",
        url=uri,
        component=relative,
        scope=f"{rule_id}:{relative}",
        detail=note,
        evidence=[*_line_evidence(relative, lines), *(extra_evidence or [])],
        confidence=confidence,
    )


def _python_findings(root: Path, path: Path, relative: str, text: str) -> tuple[list[object], bool]:
    try:
        tree = ast.parse(text, filename=relative)
    except SyntaxError:
        return [], False

    findings: list[object] = []
    calls = _calls(tree)
    call_names = [_call_name(c.func) for c in calls]

    dynamic_calls = [c for c, name in zip(calls, call_names, strict=True) if name in _DYNAMIC_CALLS]
    if dynamic_calls:
        findings.append(_make_finding(
            "AEG-SRC-001", root, path, relative,
            (c.lineno for c in dynamic_calls),
            "Dynamic execution APIs were found. Review whether their arguments can contain untrusted input.",
        ))

    # A small, deliberately conservative taint heuristic: values assigned from known HTTP
    # response APIs are marked as remote-derived, including simple aliases.
    remote_names: set[str] = set()
    for _ in range(4):
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                if value is None:
                    continue
                if _contains_remote_call(value) or (_names_in(value) & remote_names):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        new_names = _assignment_names(target) - remote_names
                        if new_names:
                            remote_names.update(new_names)
                            changed = True
        if not changed:
            break

    remote_exec_lines: list[int] = []
    for call, name in zip(calls, call_names, strict=True):
        if name not in _DYNAMIC_CALLS or not call.args:
            continue
        arg = call.args[0]
        if _contains_remote_call(arg) or (_names_in(arg) & remote_names):
            remote_exec_lines.append(call.lineno)
    if remote_exec_lines:
        findings.append(_make_finding(
            "AEG-SRC-002", root, path, relative, remote_exec_lines,
            "Remote-response data appears to reach a dynamic execution sink. Confirm the complete data flow.",
        ))

    encoded_calls = [
        c for c, name in zip(calls, call_names, strict=True)
        if name in {"base64.b64decode", "binascii.a2b_base64", "base64.urlsafe_b64decode"}
    ]
    if encoded_calls and dynamic_calls:
        findings.append(_make_finding(
            "AEG-SRC-007", root, path, relative,
            [c.lineno for c in [*encoded_calls, *dynamic_calls]],
            "Encoding/decoding and dynamic execution occur in the same source file.",
        ))

    deserialize_calls = [
        c for c, name in zip(calls, call_names, strict=True)
        if name in _DESERIALIZE_CALLS or _is_unsafe_yaml(c)
    ]
    if deserialize_calls:
        findings.append(_make_finding(
            "AEG-SRC-003", root, path, relative,
            (c.lineno for c in deserialize_calls),
            "Check whether the deserialized bytes can be controlled by an untrusted user or remote service.",
        ))

    shell_calls = [
        c for c, name in zip(calls, call_names, strict=True)
        if name in _SHELL_CALLS or (name.startswith("subprocess.") and _has_keyword_true(c, "shell"))
    ]
    if shell_calls:
        findings.append(_make_finding(
            "AEG-SRC-004", root, path, relative,
            (c.lineno for c in shell_calls),
            "Review command construction and ensure untrusted values cannot influence process arguments.",
        ))

    constants = [n.value for n in ast.walk(tree)
                 if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    has_persistence_marker = any(_PERSISTENCE_MARKER.search(value) for value in constants)
    persistence_apis = {
        "winreg.SetValueEx", "winreg.CreateKey", "winreg.CreateKeyEx",
        "plistlib.dump", "winreg.DeleteValue",
    }
    has_file_write_api = any(name in {"shutil.copy", "shutil.copy2", "Path.write_text", "Path.write_bytes"}
                             for name in call_names)
    if has_persistence_marker and (any(name in persistence_apis for name in call_names) or has_file_write_api):
        lines = [c.lineno for c, name in zip(calls, call_names, strict=True)
                 if name in persistence_apis or name in {"shutil.copy", "shutil.copy2",
                                                         "Path.write_text", "Path.write_bytes"}]
        findings.append(_make_finding(
            "AEG-SRC-005", root, path, relative, lines,
            "An autorun/startup location is referenced together with a registration or file-write operation.",
        ))

    return findings, True


def _javascript_findings(root: Path, path: Path, relative: str, text: str) -> list[object]:
    # Remove ordinary comments before matching to reduce documentation/example false positives.
    source = _JS_COMMENTS.sub(" ", text)
    dynamic = list(_JS_DYNAMIC.finditer(source))
    remote = bool(_JS_REMOTE.search(source))
    findings: list[object] = []
    if dynamic:
        lines = [source.count("\\n", 0, match.start()) + 1 for match in dynamic]
        findings.append(_make_finding(
            "AEG-SRC-001", root, path, relative, lines,
            "JavaScript dynamic-code APIs were found. Review the origin and validation of evaluated strings.",
        ))
        if remote:
            findings.append(_make_finding(
                "AEG-SRC-002", root, path, relative, lines,
                "The same file contains a network-fetch API and dynamic code execution. Confirm whether fetched data can reach the execution sink.",
                confidence=Confidence.LOW,
            ))
    return findings


def _source_files(root: Path) -> Iterable[Path]:
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d not in _EXCLUDED_DIRS and not (Path(current) / d).is_symlink()
        )
        for name in sorted(files):
            path = Path(current) / name
            if path.suffix.lower() in _SOURCE_SUFFIXES and not path.is_symlink():
                yield path


def audit_source_tree(root: Path, *, max_files: int = 5000,
                      max_file_bytes: int = 1_000_000) -> ScanResult:
    """Inspect a local source tree without executing or modifying its files."""
    root = root.expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"source path is not a directory: {root}")
    if max_files < 1 or max_file_bytes < 1:
        raise ValueError("max_files and max_file_bytes must be positive integers")

    findings: list[object] = []
    checks: list[CheckRecord] = []
    examined = skipped_large = parse_errors = read_errors = visited = 0
    truncated = False
    for path in _source_files(root):
        visited += 1
        if visited > max_files:
            truncated = True
            break
        try:
            size = path.stat().st_size
            if size > max_file_bytes:
                skipped_large += 1
                continue
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            read_errors += 1
            continue

        examined += 1
        relative = path.relative_to(root).as_posix()
        for hit in find_secrets(text):
            findings.append(_make_finding(
                "AEG-SRC-006", root, path, relative, [hit.line],
                f"Detected {hit.kind}; detected value is redacted. Verify its validity without exposing it in logs.",
                extra_evidence=[
                    Evidence.of("Secret type", hit.kind),
                    Evidence.of("Value (redacted)", hit.redacted),
                ],
            ))

        if path.suffix.lower() == ".py":
            code_findings, parsed = _python_findings(root, path, relative, text)
            findings.extend(code_findings)
            if not parsed:
                parse_errors += 1
        else:
            findings.extend(_javascript_findings(root, path, relative, text))

    incomplete = bool(truncated or skipped_large or parse_errors or read_errors)
    detail = (
        f"{examined} source file(s) examined; {len(findings)} finding(s); "
        f"{skipped_large} oversized file(s) skipped; {parse_errors} Python parse error(s); "
        f"{read_errors} read error(s)"
    )
    if truncated:
        detail += f"; stopped at the configured limit of {max_files} files"
    checks.append(CheckRecord(
        "source_audit", "source.coverage", "Local source coverage",
        CheckStatus.PARTIAL if incomplete else CheckStatus.COMPLETED, detail,
    ))
    checks.append(CheckRecord(
        "source_audit", "source.behaviour", "Suspicious-code heuristics",
        CheckStatus.COMPLETED,
        "Python AST analysis plus JavaScript pattern analysis; findings require human review and are not malware verdicts.",
    ))

    now = datetime.now(UTC)
    scan_id = uuid.uuid4().hex[:12]
    return ScanResult(
        scan_id=scan_id,
        target=root.as_uri(),
        status=ScanStatus.INCOMPLETE if incomplete else ScanStatus.COMPLETED,
        started_at=now,
        finished_at=now,
        config={
            "mode": "local_source_audit",
            "max_files": max_files,
            "max_file_bytes": max_file_bytes,
            "extensions": sorted(_SOURCE_SUFFIXES),
            "network_requests": 0,
            "file_execution": False,
        },
        authorization={
            "method": "local_source_audit",
            "domain": str(root),
            "verified_at": now.isoformat(),
            "detail": "Only the selected local directory was read. Files were not executed or modified.",
        },
        findings=findings,  # type: ignore[arg-type]
        checks=checks,
        limitations=[
            "Static heuristics cannot prove that code is a backdoor or that a suspected issue is exploitable.",
            "This pass analyses Python with AST and JavaScript/TypeScript with pattern matching; other languages are not covered.",
            "Obfuscation, reflection, dynamically generated code and complex cross-file data flows can evade detection.",
            "The scanner does not execute files, install packages, contact hosts or validate discovered credentials.",
            "Excluded directories: " + ", ".join(sorted(_EXCLUDED_DIRS)) + ".",
        ],
        stats={
            "requests_sent": 0, "pages_fetched": 0, "html_pages": 0, "scripts_fetched": 0,
            "fetch_errors": read_errors, "budget_exhausted": False, "source_file_limit_reached": truncated,
            "audit_events": 0, "source_files_examined": examined, "source_files_seen": visited - int(truncated),
            "source_files_skipped_large": skipped_large,
        },
        audit=[],
        error=None,
        lab_mode=False,
    )
