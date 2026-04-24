"""Finding dataclass, Severity enum, and Scanner orchestration."""
from __future__ import annotations
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional
import pathspec

class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"

@dataclass
class Finding:
    rule_id: str
    severity: Severity
    file: str
    line: int
    message: str
    suggestion: str
    category: str
    snippet: str = ""

    def __hash__(self) -> int:
        return hash((self.rule_id, self.file, self.line, self.message))

@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    rules_run: int = 0
    duration_seconds: float = 0.0
    base_branch: str = "main"

    @property
    def total_findings(self) -> int:
        return len(self.findings)

    @property
    def by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts

    @property
    def by_category(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.category] = counts.get(f.category, 0) + 1
        return counts

    @property
    def risk_score(self) -> int:
        weights = {Severity.INFO: 1, Severity.WARNING: 3, Severity.ERROR: 7, Severity.CRITICAL: 15}
        score = sum(weights.get(f.severity, 1) for f in self.findings)
        return min(score, 100)

class Scanner:
    def __init__(self, config: Any, git_utils: Any) -> None:
        self.config = config
        self.git = git_utils

    def scan(self, base_branch: str = "main", enabled_rules: Optional[list[str]] = None) -> ScanResult:
        import time
        start = time.monotonic()
        changed_files = self.git.get_changed_files(base_branch)
        diffs = self.git.get_diff(base_branch)
        filtered_files = self._filter_files(changed_files)
        rule_functions = self._load_rules(enabled_rules)
        findings: list[Finding] = []
        rules_run = 0

        with ThreadPoolExecutor(max_workers=min(8, len(rule_functions) or 1)) as executor:
            future_to_rule: dict[Any, tuple[str, Callable[..., list[Finding]]]] = {}
            for rule_id, rule_fn in rule_functions:
                future = executor.submit(self._run_rule_safely, rule_id, rule_fn, filtered_files, diffs)
                future_to_rule[future] = (rule_id, rule_fn)
            for future in as_completed(future_to_rule):
                rule_id, _ = future_to_rule[future]
                try:
                    result = future.result()
                    if result:
                        findings.extend(result)
                except Exception:
                    continue
                rules_run += 1

        findings = self._deduplicate(findings)
        findings = self._filter_by_severity(findings)
        findings.sort(key=lambda f: severity_order(f.severity), reverse=True)

        elapsed = time.monotonic() - start
        return ScanResult(
            findings=findings,
            files_scanned=len(filtered_files),
            rules_run=rules_run,
            duration_seconds=round(elapsed, 2),
            base_branch=base_branch,
        )

    def _filter_files(self, files: list[str]) -> list[str]:
        ignore_patterns = self.config.get("ignore_paths", [])
        if not ignore_patterns:
            return files
        spec = pathspec.PathSpec.from_lines("gitwildmatch", ignore_patterns)
        return [f for f in files if not spec.match_file(f)]

    def _load_rules(self, enabled_rules: Optional[list[str]] = None) -> list[tuple[str, Callable[..., list[Finding]]]]:
        rules: list[tuple[str, Callable[..., list[Finding]]]] = []
        packages = ["pr_guardian.rules.security", "pr_guardian.rules.quality", "pr_guardian.rules.testing", "pr_guardian.rules.breaking"]
        for pkg_name in packages:
            try:
                import importlib
                pkg = importlib.import_module(pkg_name)
                for attr_name in dir(pkg):
                    if attr_name.startswith("_"):
                        continue
                    obj = getattr(pkg, attr_name)
                    if callable(obj) and getattr(obj, "_is_rule", False):
                        rule_id = getattr(obj, "_rule_id", attr_name)
                        if enabled_rules:
                            if rule_id in enabled_rules:
                                rules.append((rule_id, obj))
                        elif self.config.is_rule_enabled(rule_id):
                            rules.append((rule_id, obj))
            except ImportError:
                continue
        return rules

    def _run_rule_safely(self, rule_id: str, rule_fn: Callable, files: list[str], diffs: dict[str, str]) -> list[Finding]:
        try:
            return rule_fn(files=files, diffs=diffs, config=self.config)
        except Exception:
            return []

    def _deduplicate(self, findings: list[Finding]) -> list[Finding]:
        seen: set[tuple[str, str, int, str]] = set()
        unique: list[Finding] = []
        for f in findings:
            key = (f.rule_id, f.file, f.line, f.message)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique

    def _filter_by_severity(self, findings: list[Finding]) -> list[Finding]:
        min_sev = self.config.get("minimum_severity", "info")
        levels = {"info": 0, "warning": 1, "error": 2, "critical": 3}
        threshold = levels.get(min_sev, 0)
        return [f for f in findings if levels.get(f.severity.value, 0) >= threshold]

def severity_order(sev: Severity) -> int:
    return {Severity.CRITICAL: 4, Severity.ERROR: 3, Severity.WARNING: 2, Severity.INFO: 1}.get(sev, 0)

def rule(rule_id: str, category: str = "general"):
    def decorator(fn):
        fn._is_rule = True
        fn._rule_id = rule_id
        fn._category = category
        return fn
    return decorator
