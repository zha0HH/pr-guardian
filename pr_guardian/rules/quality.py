"""Code quality rules for PR review."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from pr_guardian.scanner import Finding, Severity, rule


@rule("file_too_large", category="quality")
def file_too_large(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Flag new or modified files that exceed a size threshold."""
    findings: list[Finding] = []
    max_lines = config.get_rule_config("file_too_large").get("max_lines", 500)
    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.jsx', '.tsx', '.go', '.rs', '.java', '.rb')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            line_count = len(file_diff)
        elif isinstance(file_diff, str):
            line_count = len([l for l in file_diff.splitlines() if l.startswith("+") and not l.startswith("+++")])
        else:
            line_count = 0

        if line_count > max_lines:
            findings.append(Finding(
                rule_id="file_too_large",
                severity=Severity.WARNING,
                file=filepath,
                line=0,
                message=f"File has {line_count} changed/added lines (threshold: {max_lines}).",
                suggestion=f"Consider splitting this file into smaller modules. Large files are harder to review and maintain.",
                category="quality",
            ))
    return findings


@rule("function_too_long", category="quality")
def function_too_long(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect functions or methods that are excessively long."""
    findings: list[Finding] = []
    max_lines = config.get_rule_config("function_too_long").get("max_lines", 100)

    if isinstance(diffs, str):
        return findings

    func_patterns = [
        ('.py', r'^\s*def\s+(\w+)', r'^\s*(?:def\s+|class\s+|@)', None),
        ('.js', r'(?:function\s+(\w+)|(\w+)\s*[:=]\s*(?:function|\([^)]*\)\s*=>))', r'^\s*(?:function\s+|class\s+|\})\s*$', r'^\s*\}'),
        ('.ts', r'(?:function\s+(\w+)|(\w+)\s*[:=]\s*(?:function|\([^)]*\)\s*=>))', r'^\s*(?:function\s+|class\s+|\})\s*$', r'^\s*\}'),
    ]

    for filepath in files:
        ext = '.' + filepath.rsplit('.', 1)[-1] if '.' in filepath else ''
        matching_pattern = next((p for p in func_patterns if p[0] == ext), None)
        if not matching_pattern:
            continue

        _, start_pat, end_pat, alt_end_pat = matching_pattern
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            lines = [l for _, l in file_diff]
        elif isinstance(file_diff, str):
            lines = [l[1:] for l in file_diff.splitlines() if l.startswith('+') and not l.startswith('+++')]
        else:
            continue

        in_func = False
        func_start = 0
        func_name = ""
        for i, line in enumerate(lines):
            if not in_func and re.search(start_pat, line):
                in_func = True
                func_start = i
                m = re.search(start_pat, line)
                func_name = m.group(1) or m.group(2) or "unknown"
            elif in_func:
                end_match = False
                if end_pat and re.search(end_pat, line):
                    end_match = True
                if alt_end_pat and re.search(alt_end_pat, line):
                    end_match = True

                if end_match or i == len(lines) - 1:
                    length = i - func_start
                    if length > max_lines:
                        findings.append(Finding(
                            rule_id="function_too_long",
                            severity=Severity.WARNING,
                            file=filepath,
                            line=func_start + 1,
                            message=f"Function '{func_name}' is {length} lines long (threshold: {max_lines}).",
                            suggestion="Extract logical sections into smaller helper functions. Each function should do one thing well.",
                            category="quality",
                        ))
                    in_func = False
    return findings


@rule("todo_fixme", category="quality")
def todo_fixme(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Flag excessive TODO/FIXME/HACK comments in changed code."""
    findings: list[Finding] = []
    max_count = config.get_rule_config("todo_fixme").get("max_count", 5)

    if isinstance(diffs, str):
        return findings

    marker_pattern = re.compile(r'(?:TODO|FIXME|HACK|XXX|WORKAROUND|TEMP|KLUDGE)\b', re.IGNORECASE)

    for filepath in files:
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            lines = [(ln, l) for ln, l in file_diff]
        elif isinstance(file_diff, str):
            lines = []
            for ln, line in enumerate(file_diff.splitlines(), 1):
                if line.startswith("+") and not line.startswith("+++"):
                    lines.append((ln, line[1:]))
        else:
            continue

        count = 0
        for lineno, line in lines:
            if marker_pattern.search(line):
                count += 1
                if count <= max_count:
                    findings.append(Finding(
                        rule_id="todo_fixme",
                        severity=Severity.INFO,
                        file=filepath,
                        line=lineno,
                        message=f"Found {marker_pattern.search(line).group(0)} comment.",
                        suggestion="Address or track this item before merging. Create a ticket if it can't be fixed now.",
                        category="quality",
                        snippet=line.strip()[:120],
                    ))

        if count > max_count:
            findings.append(Finding(
                rule_id="todo_fixme",
                severity=Severity.WARNING,
                file=filepath,
                line=0,
                message=f"File has {count} TODO/FIXME markers (threshold: {max_count}).",
                suggestion="Too many unresolved items. Reduce technical debt before merging.",
                category="quality",
            ))
    return findings


@rule("print_statements", category="quality")
def print_statements(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect leftover debug print/console.log statements."""
    findings: list[Finding] = []

    patterns = [
        (r'^\s*print\s*\(', '.py', "print() statement"),
        (r'^\s*console\.log\s*\(', '.js', "console.log()"),
        (r'^\s*console\.log\s*\(', '.ts', "console.log()"),
        (r'^\s*console\.log\s*\(', '.jsx', "console.log()"),
        (r'^\s*console\.log\s*\(', '.tsx', "console.log()"),
        (r'^\s*console\.debug\s*\(', '.js', "console.debug()"),
        (r'^\s*console\.warn\s*\(', '.js', "console.warn()"),
        (r'^\s*fmt\.Print(?:ln|f)?\s*\(', '.go', "fmt.Print statement"),
        (r'^\s*System\.out\.print', '.java', "System.out.print statement"),
        (r'^\s*var_dump\s*\(', '.php', "var_dump()"),
        (r'^\s*dd\s*\(', '.php', "dd() debug helper"),
    ]

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        ext = '.' + filepath.rsplit('.', 1)[-1] if '.' in filepath else ''
        relevant = [(p, e, m) for p, e, m in patterns if e == ext]
        if not relevant:
            continue

        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            lines = [(ln, l) for ln, l in file_diff]
        elif isinstance(file_diff, str):
            lines = [(ln, l[1:]) for ln, l in enumerate(file_diff.splitlines(), 1)
                     if l.startswith('+') and not l.startswith('+++')]
        else:
            continue

        for lineno, line in lines:
            for pattern, _, msg in relevant:
                if re.search(pattern, line):
                    findings.append(Finding(
                        rule_id="print_statements",
                        severity=Severity.WARNING,
                        file=filepath,
                        line=lineno,
                        message=f"Leftover {msg} found.",
                        suggestion="Remove debug output before merging. Use proper logging instead of print statements.",
                        category="quality",
                        snippet=line.strip()[:120],
                    ))
                    break
    return findings


@rule("bare_except", category="quality")
def bare_except(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect bare except: clauses that catch all exceptions including SystemExit."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith('.py'):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            lines = [(ln, l) for ln, l in file_diff]
        elif isinstance(file_diff, str):
            lines = [(ln, l[1:]) for ln, l in enumerate(file_diff.splitlines(), 1)
                     if l.startswith('+') and not l.startswith('+++')]
        else:
            continue

        for lineno, line in lines:
            if re.match(r'^\s*except\s*:', line):
                findings.append(Finding(
                    rule_id="bare_except",
                    severity=Severity.WARNING,
                    file=filepath,
                    line=lineno,
                    message="Bare 'except:' clause catches all exceptions.",
                    suggestion="Catch specific exceptions. At minimum, use 'except Exception:' to avoid catching SystemExit and KeyboardInterrupt.",
                    category="quality",
                    snippet=line.strip()[:120],
                ))
    return findings


@rule("exception_swallowing", category="quality")
def exception_swallowing(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect except blocks that silently swallow exceptions with just 'pass'."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith('.py'):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            lines = [(ln, l) for ln, l in file_diff]
        elif isinstance(file_diff, str):
            lines = [(ln, l[1:]) for ln, l in enumerate(file_diff.splitlines(), 1)
                     if l.startswith('+') and not l.startswith('+++')]
        else:
            continue

        in_except = False
        except_line = 0
        for lineno, line in lines:
            if re.match(r'^\s*except', line):
                in_except = True
                except_line = lineno
            elif in_except:
                stripped = line.strip()
                if stripped == 'pass' and not line.startswith('#'):
                    findings.append(Finding(
                        rule_id="exception_swallowing",
                        severity=Severity.WARNING,
                        file=filepath,
                        line=except_line,
                        message="Exception silently swallowed with 'pass'.",
                        suggestion="At minimum, log the exception. Consider whether the exception should be re-raised or handled explicitly.",
                        category="quality",
                    ))
                if re.match(r'^\S', line) and not line.strip().startswith('#'):
                    in_except = False
    return findings


@rule("missing_type_hints", category="quality")
def missing_type_hints(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Flag new Python functions that lack type annotations."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        return findings

    func_def = re.compile(r'^\s*def\s+(\w+)\s*\(([^)]*)\)\s*(?:->\s*(\S+))?\s*:')

    for filepath in files:
        if not filepath.endswith('.py'):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            lines = [(ln, l) for ln, l in file_diff]
        elif isinstance(file_diff, str):
            lines = [(ln, l[1:]) for ln, l in enumerate(file_diff.splitlines(), 1)
                     if l.startswith('+') and not l.startswith('+++')]
        else:
            continue

        for lineno, line in lines:
            m = func_def.match(line)
            if m:
                func_name = m.group(1)
                if func_name.startswith('_') and not func_name.startswith('__'):
                    continue  # skip private methods
                params = m.group(2).strip()
                returns = m.group(3)

                no_return_type = not returns
                no_param_types = params and ':' not in params and params != 'self' and params != 'cls'

                if no_return_type or no_param_types:
                    findings.append(Finding(
                        rule_id="missing_type_hints",
                        severity=Severity.INFO,
                        file=filepath,
                        line=lineno,
                        message=f"Function '{func_name}' is missing type annotations.",
                        suggestion="Add type hints for parameters and return value to improve code clarity and enable static analysis.",
                        category="quality",
                        snippet=line.strip()[:120],
                    ))
    return findings


@rule("commented_out_code", category="quality")
def commented_out_code(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect large blocks of commented-out code."""
    findings: list[Finding] = []

    code_pattern = re.compile(r'^\s*[#//]\s*(?:def\s+|class\s+|if\s+|for\s+|while\s+|return\s+|import\s+|from\s+|const\s+|let\s+|var\s+|function\s+|print\s*\(|console\.)', re.IGNORECASE)

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            lines = [(ln, l) for ln, l in file_diff]
        elif isinstance(file_diff, str):
            lines = [(ln, l[1:]) for ln, l in enumerate(file_diff.splitlines(), 1)
                     if l.startswith('+') and not l.startswith('+++')]
        else:
            continue

        consecutive = 0
        block_start = 0
        for lineno, line in lines:
            if code_pattern.search(line):
                if consecutive == 0:
                    block_start = lineno
                consecutive += 1
            else:
                if consecutive >= 5:
                    findings.append(Finding(
                        rule_id="commented_out_code",
                        severity=Severity.INFO,
                        file=filepath,
                        line=block_start,
                        message=f"Block of {consecutive} lines of commented-out code.",
                        suggestion="Remove commented-out code before merging. Use version control history to recover old code if needed.",
                        category="quality",
                    ))
                consecutive = 0

        if consecutive >= 5:
            findings.append(Finding(
                rule_id="commented_out_code",
                severity=Severity.INFO,
                file=filepath,
                line=block_start,
                message=f"Block of {consecutive} lines of commented-out code.",
                suggestion="Remove commented-out code before merging.",
                category="quality",
            ))
    return findings


@rule("magic_numbers", category="quality")
def magic_numbers(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Flag unexplained numeric literals (magic numbers)."""
    findings: list[Finding] = []

    magic_pattern = re.compile(r'(?<![a-zA-Z_."\'])'  # not part of identifier
                               r'(?<!\d)'  # not part of larger number
                               r'(?P<num>\d{2,})'  # 2+ digit number
                               r'(?!\d)'  # not part of larger number
                               r'(?![a-zA-Z_"\'])')  # not followed by identifier

    allowed = {0, 1, -1, 2, 10, 100, 1000, 24, 60, 365, 1024}

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.jsx', '.tsx')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            lines = [(ln, l) for ln, l in file_diff]
        elif isinstance(file_diff, str):
            lines = [(ln, l[1:]) for ln, l in enumerate(file_diff.splitlines(), 1)
                     if l.startswith('+') and not l.startswith('+++')]
        else:
            continue

        for lineno, line in lines:
            if line.strip().startswith(('#', '//', '/*', '*')):
                continue
            for match in magic_pattern.finditer(line):
                num = int(match.group('num'))
                if num not in allowed:
                    findings.append(Finding(
                        rule_id="magic_numbers",
                        severity=Severity.INFO,
                        file=filepath,
                        line=lineno,
                        message=f"Magic number '{num}' used without explanation.",
                        suggestion="Define a named constant with a descriptive name to explain the meaning of this value.",
                        category="quality",
                        snippet=line.strip()[:120],
                    ))
                    break
    return findings


@rule("deeply_nested", category="quality")
def deeply_nested(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect code blocks nested deeper than the configured threshold."""
    findings: list[Finding] = []
    max_depth = config.get_rule_config("deeply_nested").get("max_depth", 4)

    indent_increase = re.compile(r'(?::\s*$|{\s*$)')

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.jsx', '.tsx')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            lines = [(ln, l) for ln, l in file_diff]
        elif isinstance(file_diff, str):
            lines = [(ln, l[1:]) for ln, l in enumerate(file_diff.splitlines(), 1)
                     if l.startswith('+') and not l.startswith('+++')]
        else:
            continue

        for lineno, line in lines:
            indent = len(line) - len(line.lstrip())
            depth = indent // 4
            if depth > max_depth and line.strip():
                findings.append(Finding(
                    rule_id="deeply_nested",
                    severity=Severity.WARNING,
                    file=filepath,
                    line=lineno,
                    message=f"Code nested {depth} levels deep (threshold: {max_depth}).",
                    suggestion="Extract nested logic into separate functions or use early returns to reduce nesting depth.",
                    category="quality",
                    snippet=line.strip()[:120],
                ))
                break  # one finding per file is enough
    return findings


@rule("import_order", category="quality")
def import_order(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Check for non-standard import ordering (stdlib, third-party, local)."""
    findings: list[Finding] = []

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith('.py'):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            lines = [(ln, l) for ln, l in file_diff]
        elif isinstance(file_diff, str):
            lines = [(ln, l[1:]) for ln, l in enumerate(file_diff.splitlines(), 1)
                     if l.startswith('+') and not l.startswith('+++')]
        else:
            continue

        imports: list[tuple[int, str, str]] = []  # (lineno, type, statement)
        for lineno, line in lines:
            stripped = line.strip()
            if stripped.startswith('import ') or stripped.startswith('from '):
                if 'stdlib' in stripped.lower() or any(
                    mod in stripped for mod in ['os', 'sys', 're', 'json', 'datetime', 'collections',
                                                 'pathlib', 'typing', 'io', 'math', 'random', 'logging',
                                                 'subprocess', 'hashlib', 'functools', 'itertools']
                ):
                    imports.append((lineno, 'stdlib', stripped))
                elif '.' in stripped.split()[1].split('.')[0] or stripped.split()[1] in (
                    'click', 'rich', 'requests', 'flask', 'django', 'fastapi', 'numpy', 'pandas',
                    'pytest', 'sqlalchemy', 'yaml', 'toml',
                ):
                    imports.append((lineno, 'third_party', stripped))
                else:
                    imports.append((lineno, 'local', stripped))

        order = {'stdlib': 0, 'third_party': 1, 'local': 2}
        last_order = -1
        for lineno, imp_type, line in imports:
            current = order.get(imp_type, 99)
            if current < last_order and last_order >= 0:
                findings.append(Finding(
                    rule_id="import_order",
                    severity=Severity.INFO,
                    file=filepath,
                    line=lineno,
                    message="Imports are not in the standard order (stdlib → third-party → local).",
                    suggestion="Group imports: standard library first, then third-party packages, then local modules. Add a blank line between groups.",
                    category="quality",
                    snippet=line.strip()[:120],
                ))
                break
            last_order = current
    return findings
