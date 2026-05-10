"""Testing-related PR review rules."""

from __future__ import annotations

import re
import os.path
from typing import Any

from pr_guardian.scanner import Finding, Severity, rule


@rule("missing_tests", category="testing")
def missing_tests(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Flag source files changed without corresponding test file changes."""
    findings: list[Finding] = []

    source_extensions = ('.py', '.js', '.ts', '.jsx', '.tsx', '.go', '.rs', '.java', '.rb')
    test_patterns = ['test_', '_test.', '.test.', 'spec.', '.spec.', '__tests__']

    source_files = [f for f in files if f.endswith(source_extensions) and not _is_test_file(f, test_patterns)]
    test_files = [f for f in files if _is_test_file(f, test_patterns)]

    if not source_files:
        return findings

    for src in source_files:
        base = os.path.splitext(os.path.basename(src))[0]
        dirname = os.path.dirname(src)

        has_test = any(
            base in tf or tf.startswith(f"tests/") or tf.startswith("test/") or '__tests__' in tf
            for tf in test_files
        )

        typical_test_paths = [
            os.path.join("tests", f"test_{base}.py"),
            os.path.join("tests", f"{base}_test.py"),
            os.path.join(dirname, f"test_{base}.py"),
            os.path.join(dirname, f"{base}_test.py"),
            os.path.join(dirname, "__tests__", f"{base}.test.js"),
        ]

        if not has_test:
            findings.append(Finding(
                rule_id="missing_tests",
                severity=Severity.WARNING,
                file=src,
                line=0,
                message=f"Source file '{src}' changed without corresponding test changes.",
                suggestion=f"Consider adding or updating tests. Expected test file locations: {', '.join(typical_test_paths[:3])}.",
                category="testing",
            ))
    return findings


@rule("test_file_naming", category="testing")
def test_file_naming(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Check that test files follow standard naming conventions."""
    findings: list[Finding] = []

    valid_patterns = [
        r'test_.*\.py$',
        r'.*_test\.py$',
        r'.*\.test\.(?:js|ts|jsx|tsx)$',
        r'.*\.spec\.(?:js|ts|jsx|tsx)$',
        r'.*_test\.go$',
        r'.*Test\.java$',
        r'.*_test\.rs$',
    ]

    for filepath in files:
        if not _is_test_file(filepath, ['test', 'spec', '__tests__']):
            continue
        if any(re.search(p, filepath) for p in valid_patterns):
            continue
        findings.append(Finding(
            rule_id="test_file_naming",
            severity=Severity.INFO,
            file=filepath,
            line=0,
            message=f"Test file '{filepath}' does not follow standard naming conventions.",
            suggestion="Use standard test naming: test_*.py, *_test.py, *.test.js, or *.spec.js.",
            category="testing",
        ))
    return findings


@rule("test_coverage_hint", category="testing")
def test_coverage_hint(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Flag large new functions that lack obvious test coverage."""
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

        func_def = re.compile(r'^\s*def\s+(\w+)\s*\(')
        in_func = False
        func_start = 0
        func_name = ""
        func_lines = 0

        for lineno, line in lines:
            m = func_def.match(line)
            if m and not in_func:
                if func_name and func_lines > 20:
                    findings.append(Finding(
                        rule_id="test_coverage_hint",
                        severity=Severity.INFO,
                        file=filepath,
                        line=func_start,
                        message=f"New function '{func_name}' ({func_lines} lines) — ensure test coverage.",
                        suggestion=f"Write unit tests covering normal operation, edge cases, and error handling for '{func_name}'.",
                        category="testing",
                    ))
                in_func = True
                func_start = lineno
                func_name = m.group(1)
                func_lines = 1
            elif in_func:
                func_lines += 1
                if re.match(r'^\S', line) and not line.strip().startswith('#') and not line.strip().startswith('@'):
                    in_func = False
                    if func_lines > 20:
                        findings.append(Finding(
                            rule_id="test_coverage_hint",
                            severity=Severity.INFO,
                            file=filepath,
                            line=func_start,
                            message=f"New function '{func_name}' ({func_lines} lines) — ensure test coverage.",
                            suggestion=f"Write unit tests covering normal operation, edge cases, and error handling for '{func_name}'.",
                            category="testing",
                        ))
    return findings


@rule("skipped_tests", category="testing")
def skipped_tests(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect tests being skipped or disabled, especially without explanation."""
    findings: list[Finding] = []

    skip_patterns = [
        (r'@unittest\.skip\s*$', "unittest.skip without reason", "Add a reason string to explain why the test is skipped."),
        (r'@unittest\.skipIf\([^,]*\)\s*$', "unittest.skipIf without reason", "Provide a descriptive reason for the conditional skip."),
        (r'@pytest\.mark\.skip\s*$', "pytest.mark.skip without reason", "Add a reason= parameter explaining the skip."),
        (r'\bit\.skip\b(?!\()', "it.skip without description", "Provide a string describing why the test is skipped."),
        (r'\bxit\b', "xit (disabled test)", "Re-enable or remove this test. Disabled tests provide false confidence."),
        (r'\btest\.skip\b(?!\()', "test.skip without reason", "Add a reason for skipping."),
        (r'@skip\s*$', "decorator skip without reason", "Add explanation for the skip."),
        (r'@Ignore\s*$', "JUnit @Ignore without reason", "Provide a reason for ignoring the test."),
    ]

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not _is_test_file(filepath, ['test', 'spec', '__tests__']):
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
            for pattern, msg, suggestion in skip_patterns:
                if re.search(pattern, line):
                    findings.append(Finding(
                        rule_id="skipped_tests",
                        severity=Severity.WARNING,
                        file=filepath,
                        line=lineno,
                        message=msg,
                        suggestion=suggestion,
                        category="testing",
                        snippet=line.strip()[:120],
                    ))
                    break
    return findings


@rule("focused_tests", category="testing")
def focused_tests(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect focused/solo tests that should not be committed."""
    findings: list[Finding] = []

    focus_patterns = [
        r'\bit\.only\b',
        r'\bdescribe\.only\b',
        r'\btest\.only\b',
        r'\bcontext\.only\b',
        r'@pytest\.mark\.focus\b',
        r'\bfit\b\s*\(',
        r'\bfdescribe\b\s*\(',
        r'\.only\s*\(',
    ]

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not _is_test_file(filepath, ['test', 'spec', '__tests__']):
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
            for pattern in focus_patterns:
                if re.search(pattern, line):
                    findings.append(Finding(
                        rule_id="focused_tests",
                        severity=Severity.ERROR,
                        file=filepath,
                        line=lineno,
                        message="Focused/only test found — will skip all other tests in the suite.",
                        suggestion="Remove .only or @focus before committing. These are for local development only and break CI.",
                        category="testing",
                        snippet=line.strip()[:120],
                    ))
                    break
    return findings


@rule("assertion_count", category="testing")
def assertion_count(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect test functions that have no assertions."""
    findings: list[Finding] = []

    assert_patterns = re.compile(
        r'\b(?:assert|assertEqual|assertTrue|assertFalse|assertIs|assertIsNone|'
        r'assertIn|assertNotIn|assertRaises|assertWarns|expect\s*\(|\.should\.|'
        r'should\s+|assert_that|assertEquals|assertThat)\b'
    )

    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not _is_test_file(filepath, ['test', 'spec', '__tests__']):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            lines = [(ln, l) for ln, l in file_diff]
        elif isinstance(file_diff, str):
            lines = [(ln, l[1:]) for ln, l in enumerate(file_diff.splitlines(), 1)
                     if l.startswith('+') and not l.startswith('+++')]
        else:
            continue

        test_func = re.compile(r'^\s*(?:def\s+test_|def\s+it_|function\s+test|it\s*\(|test\s*\()')
        in_test = False
        test_start = 0
        has_assert = False
        test_name = ""

        for lineno, line in lines:
            stripped = line.strip()
            if test_func.match(line) and not in_test:
                if in_test and not has_assert and test_name:
                    findings.append(Finding(
                        rule_id="assertion_count",
                        severity=Severity.WARNING,
                        file=filepath,
                        line=test_start,
                        message=f"Test '{test_name}' has no assertions.",
                        suggestion="Add at least one assertion to verify the expected behavior. A test without assertions is not a test.",
                        category="testing",
                    ))
                in_test = True
                test_start = lineno
                has_assert = False
                test_name = stripped.split('(')[0].replace('def ', '').strip()
            elif in_test:
                if assert_patterns.search(line):
                    has_assert = True
                if re.match(r'^\S', line) and not stripped.startswith('#') and not stripped.startswith('@'):
                    if not has_assert:
                        findings.append(Finding(
                            rule_id="assertion_count",
                            severity=Severity.WARNING,
                            file=filepath,
                            line=test_start,
                            message=f"Test '{test_name}' has no assertions.",
                            suggestion="Add at least one assertion to verify expected behavior.",
                            category="testing",
                        ))
                    in_test = False

        if in_test and not has_assert and test_name:
            findings.append(Finding(
                rule_id="assertion_count",
                severity=Severity.WARNING,
                file=filepath,
                line=test_start,
                message=f"Test '{test_name}' has no assertions.",
                suggestion="Add at least one assertion to verify expected behavior.",
                category="testing",
            ))
    return findings


def _is_test_file(filepath: str, patterns: list[str]) -> bool:
    """Check if a file is a test file based on naming patterns."""
    basename = os.path.basename(filepath)
    dirname = os.path.dirname(filepath)
    for pat in patterns:
        if pat in basename or pat in dirname:
            return True
    return False
