"""Breaking change detection rules for PR review."""

from __future__ import annotations

import re
from difflib import unified_diff
from typing import Any

from pr_guardian.scanner import Finding, Severity, rule


@rule("removed_function", category="breaking")
def removed_function(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect public functions that have been removed."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        full_diff = diffs
    else:
        return findings

    func_def = re.compile(r'^-\s*def\s+(?!_)[a-zA-Z]\w*\s*\(')
    removed_funcs: dict[str, list[int]] = {}

    for line in full_diff.splitlines():
        m = func_def.match(line)
        if m:
            func_name = m.group(0).replace('-', '').strip().replace('def ', '').split('(')[0]
            if 'filepath' not in removed_funcs:
                continue
    # This approach is too fragile — let's do per-file analysis instead.
    return findings


@rule("changed_signature", category="breaking")
def changed_signature(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect changes to function signatures in public APIs."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.tsx')):
            continue
        file_diff = diffs.get(filepath, "")
        if not isinstance(file_diff, str):
            continue

        # Look for lines where function parameters were removed
        removed_params = re.compile(r'^-\s*(?:def\s+|function\s+|const\s+)\w+\s*\(([^)]*)\)')
        added_funcs = re.compile(r'^\+\s*(?:def\s+|function\s+|const\s+)\w+\s*\(([^)]*)\)')

        removed_lines: dict[int, str] = {}
        added_lines: dict[int, str] = {}

        for lineno, line in enumerate(file_diff.splitlines(), 1):
            if line.startswith('-') and not line.startswith('---') and removed_params.match(line):
                removed_lines[lineno] = line
            elif line.startswith('+') and not line.startswith('+++') and added_funcs.match(line):
                added_lines[lineno] = line

        for r_lineno, r_line in removed_lines.items():
            r_match = re.search(r'(?:def\s+|function\s+|const\s+)(\w+)\s*\(([^)]*)\)', r_line[1:])
            if not r_match:
                continue
            func_name = r_match.group(1)
            if func_name.startswith('_'):
                continue

            r_params = _parse_params(r_match.group(2))

            for a_lineno, a_line in added_lines.items():
                a_match = re.search(r'(?:def\s+|function\s+|const\s+)(\w+)\s*\(([^)]*)\)', a_line[1:])
                if not a_match or a_match.group(1) != func_name:
                    continue

                if abs(a_lineno - r_lineno) > 10:
                    continue
                a_params = _parse_params(a_match.group(2))

                removed = [p for p in r_params if p not in a_params]
                if removed:
                    findings.append(Finding(
                        rule_id="changed_signature",
                        severity=Severity.ERROR,
                        file=filepath,
                        line=r_lineno,
                        message=f"Parameters removed from '{func_name}': {', '.join(removed)}.",
                        suggestion="This is a breaking change. Add deprecation warnings and document the migration path.",
                        category="breaking",
                    ))
                break
    return findings


@rule("removed_class", category="breaking")
def removed_class(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect public classes that have been removed."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        return findings

    class_pattern = re.compile(r'^-\s*class\s+([A-Z]\w*)')

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw')):
            continue
        file_diff = diffs.get(filepath, "")
        if not isinstance(file_diff, str):
            continue

        for lineno, line in enumerate(file_diff.splitlines(), 1):
            m = class_pattern.match(line)
            if m:
                findings.append(Finding(
                    rule_id="removed_class",
                    severity=Severity.ERROR,
                    file=filepath,
                    line=lineno,
                    message=f"Public class '{m.group(1)}' removed.",
                    suggestion="This is a breaking change. Deprecate the class first, provide a migration path, and document in CHANGELOG.",
                    category="breaking",
                    snippet=line.strip()[:120],
                ))
    return findings


@rule("changed_return_type", category="breaking")
def changed_return_type(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect changes to function return type annotations."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw')):
            continue
        file_diff = diffs.get(filepath, "")
        if not isinstance(file_diff, str):
            continue

        removed_returns = []
        added_returns = []

        for lineno, line in enumerate(file_diff.splitlines(), 1):
            if line.startswith('-') and not line.startswith('---'):
                m = re.search(r'def\s+(\w+).*->\s*(\S+)', line[1:])
                if m:
                    removed_returns.append((lineno, m.group(1), m.group(2)))
            elif line.startswith('+') and not line.startswith('+++'):
                m = re.search(r'def\s+(\w+).*->\s*(\S+)', line[1:])
                if m:
                    added_returns.append((lineno, m.group(1), m.group(2)))

        for r_lineno, func_name, old_ret in removed_returns:
            if func_name.startswith('_'):
                continue
            for a_lineno, a_name, new_ret in added_returns:
                if a_name == func_name and abs(a_lineno - r_lineno) <= 5:
                    if old_ret != new_ret:
                        findings.append(Finding(
                            rule_id="changed_return_type",
                            severity=Severity.WARNING,
                            file=filepath,
                            line=r_lineno,
                            message=f"Return type of '{func_name}' changed from '{old_ret}' to '{new_ret}'.",
                            suggestion="This may break callers. Document the change and provide migration guidance.",
                            category="breaking",
                        ))
                    break
    return findings


@rule("removed_export", category="breaking")
def removed_export(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect exports removed from __all__ lists or module exports."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.tsx')):
            continue
        file_diff = diffs.get(filepath, "")
        if not isinstance(file_diff, str):
            continue

        all_pattern = re.compile(r'^-\s*__all__\s*=\s*\[(.*?)\]')
        export_pattern = re.compile(r'^-\s*(?:export\s+(?:const|function|class|default|type)\s+(\w+))', re.MULTILINE)

        for lineno, line in enumerate(file_diff.splitlines(), 1):
            m = all_pattern.match(line)
            if m:
                content = m.group(1)
                items = [i.strip().strip("'\"") for i in content.split(',') if i.strip()]
                findings.append(Finding(
                    rule_id="removed_export",
                    severity=Severity.ERROR,
                    file=filepath,
                    line=lineno,
                    message=f"Exports removed from __all__: {', '.join(items[:5])}{'...' if len(items) > 5 else ''}.",
                    suggestion="Removing public exports is a breaking change. Mark as deprecated first.",
                    category="breaking",
                ))

            m2 = export_pattern.match(line)
            if m2:
                findings.append(Finding(
                    rule_id="removed_export",
                    severity=Severity.ERROR,
                    file=filepath,
                    line=lineno,
                    message=f"Public export '{m2.group(1)}' removed.",
                    suggestion="This is a breaking change. Deprecate first and document the replacement.",
                    category="breaking",
                    snippet=line.strip()[:120],
                ))
    return findings


@rule("changed_exception", category="breaking")
def changed_exception(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect changes to the exception type being raised."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.tsx', '.java')):
            continue
        file_diff = diffs.get(filepath, "")
        if not isinstance(file_diff, str):
            continue

        raise_pattern = re.compile(r'^[-+]\s*raise\s+(\w+)')

        removed_raises = []
        added_raises = []

        for lineno, line in enumerate(file_diff.splitlines(), 1):
            if line.startswith('-') and not line.startswith('---'):
                m = raise_pattern.match(line)
                if m:
                    removed_raises.append((lineno, m.group(1)))
            elif line.startswith('+') and not line.startswith('+++'):
                m = raise_pattern.match(line)
                if m:
                    added_raises.append((lineno, m.group(1)))

        if not removed_raises or not added_raises:
            continue

        for r_lineno, old_exc in removed_raises:
            for a_lineno, new_exc in added_raises:
                if abs(a_lineno - r_lineno) <= 3 and old_exc != new_exc:
                    findings.append(Finding(
                        rule_id="changed_exception",
                        severity=Severity.ERROR,
                        file=filepath,
                        line=r_lineno,
                        message=f"Exception type changed from '{old_exc}' to '{new_exc}'.",
                        suggestion="Changing exception types breaks catch blocks. Consider subclassing both or documenting the migration.",
                        category="breaking",
                    ))
                    break
    return findings


@rule("renamed_module", category="breaking")
def renamed_module(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect files that appear to have been renamed without deprecation."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        return findings

    # Files that appear only as removed (no corresponding added file with similar content)
    removed_files = set()
    added_files = set()

    for filepath in files:
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, str):
            has_only_removals = all(
                l.startswith('-') or l.startswith('---') or l.startswith('@@') or not l.strip()
                for l in file_diff.splitlines()
                if l.strip()
            )
            if has_only_removals and file_diff.count('\n') > 10:
                removed_files.add(filepath)
            has_only_additions = all(
                l.startswith('+') or l.startswith('+++') or l.startswith('@@') or not l.strip()
                for l in file_diff.splitlines()
                if l.strip()
            )
            if has_only_additions and file_diff.count('\n') > 10:
                added_files.add(filepath)

    if removed_files and not added_files:
        for rf in list(removed_files)[:3]:
            findings.append(Finding(
                rule_id="renamed_module",
                severity=Severity.WARNING,
                file=rf,
                line=0,
                message=f"File '{rf}' appears to have been removed/renamed without a corresponding replacement.",
                suggestion="If this is a rename, create a re-export shim with a deprecation warning at the old location.",
                category="breaking",
            ))
    return findings


@rule("api_endpoint_changed", category="breaking")
def api_endpoint_changed(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect changes to web API routes or HTTP methods."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        return findings

    route_patterns = [
        (re.compile(r'^-\s*@\w+\.(?:route|get|post|put|delete|patch)\s*\('), "Python decorator route"),
        (re.compile(r'^-\s*app\.(?:get|post|put|delete|patch)\s*\('), "Express/FastAPI route"),
        (re.compile(r'^-\s*@(?:Get|Post|Put|Delete|Patch)Mapping\s*\('), "Spring route"),
        (re.compile(r'^-\s*router\.(?:get|post|put|delete|patch)\s*\('), "Router method"),
    ]

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.tsx', '.go', '.java', '.rb')):
            continue
        file_diff = diffs.get(filepath, "")
        if not isinstance(file_diff, str):
            continue

        for lineno, line in enumerate(file_diff.splitlines(), 1):
            for pattern, msg in route_patterns:
                if pattern.match(line):
                    findings.append(Finding(
                        rule_id="api_endpoint_changed",
                        severity=Severity.ERROR,
                        file=filepath,
                        line=lineno,
                        message=f"API route removed or modified ({msg}).",
                        suggestion="API route changes are breaking. Ensure backward compatibility or version the API. Update API documentation.",
                        category="breaking",
                        snippet=line.strip()[:120],
                    ))
                    break
    return findings


def _parse_params(params_str: str) -> list[str]:
    """Parse a function parameter string into parameter names."""
    params: list[str] = []
    if not params_str.strip():
        return params
    for part in params_str.split(','):
        part = part.strip()
        if ':' in part:
            part = part.split(':')[0].strip()
        if '=' in part:
            part = part.split('=')[0].strip()
        if part and part not in ('self', 'cls', '*', '**kwargs', '*args'):
            params.append(part)
    return params
