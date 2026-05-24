"""Configuration management for PR Guardian.

Loads .pr-guardian.yml from the project root, merges with built-in defaults,
and provides typed accessors for rule toggling, severity thresholds, and
ignore patterns.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

import yaml


DEFAULT_CONFIG: dict[str, Any] = {
    "minimum_severity": "info",
    "fail_on": "error",
    "base_branch": "main",
    "rules": {
        "security": {
            "enabled": True,
            "hardcoded_secrets": {"enabled": True},
            "dangerous_imports": {"enabled": True},
            "sql_injection": {"enabled": True},
            "xss_patterns": {"enabled": True},
            "path_traversal": {"enabled": True},
            "weak_crypto": {"enabled": True},
            "insecure_deserialization": {"enabled": True},
            "os_command_injection": {"enabled": True},
            "open_redirect": {"enabled": True},
            "debug_mode_enabled": {"enabled": True},
            "exposed_credentials_in_logs": {"enabled": True},
            "missing_csrf_protection": {"enabled": True},
        },
        "quality": {
            "enabled": True,
            "file_too_large": {"enabled": True, "max_lines": 500},
            "function_too_long": {"enabled": True, "max_lines": 100},
            "todo_fixme": {"enabled": True, "max_count": 5},
            "print_statements": {"enabled": True},
            "bare_except": {"enabled": True},
            "exception_swallowing": {"enabled": True},
            "missing_type_hints": {"enabled": False},
            "commented_out_code": {"enabled": True},
            "magic_numbers": {"enabled": False},
            "deeply_nested": {"enabled": True, "max_depth": 4},
            "duplicate_code_patterns": {"enabled": False},
            "import_order": {"enabled": False},
        },
        "testing": {
            "enabled": True,
            "missing_tests": {"enabled": True},
            "test_file_naming": {"enabled": True},
            "test_coverage_hint": {"enabled": True},
            "skipped_tests": {"enabled": True},
            "focused_tests": {"enabled": True},
            "assertion_count": {"enabled": True},
        },
        "breaking": {
            "enabled": True,
            "removed_function": {"enabled": True},
            "changed_signature": {"enabled": True},
            "removed_class": {"enabled": True},
            "changed_return_type": {"enabled": True},
            "removed_export": {"enabled": True},
            "changed_exception": {"enabled": True},
            "renamed_module": {"enabled": True},
            "api_endpoint_changed": {"enabled": True},
        },
    },
    "ignore_paths": [
        "*.lock",
        "*.pyc",
        "__pycache__/",
        "node_modules/",
        ".git/",
        "*.min.js",
        "*.min.css",
        "*.svg",
        "*.png",
        "*.jpg",
        "dist/",
        "build/",
        "vendor/",
    ],
    "custom_patterns": {},
    "file_limits": {
        "max_size_bytes": 1048576,  # 1 MB
    },
}


class Config:
    """PR Guardian configuration loaded from file with defaults."""

    def __init__(self, config_path: Optional[str] = None) -> None:
        """Load configuration.

        Args:
            config_path: Path to a .pr-guardian.yml file.  If None, searches
                the current directory and parents.
        """
        self._raw: dict[str, Any] = {}
        self._file_config: dict[str, Any] = {}
        self._path = self._find_config(config_path) if config_path else self._discover_config()
        if self._path:
            self._file_config = self._load_yaml(self._path)
        self._raw = self._deep_merge(DEFAULT_CONFIG, self._file_config)

    def _discover_config(self) -> Optional[str]:
        """Search up from cwd for .pr-guardian.yml."""
        cwd = Path.cwd()
        for parent in [cwd] + list(cwd.parents):
            candidate = parent / ".pr-guardian.yml"
            if candidate.exists():
                return str(candidate)
        return None

    @staticmethod
    def _find_config(path: str) -> Optional[str]:
        p = Path(path)
        return str(p) if p.exists() else None

    @staticmethod
    def _load_yaml(path: str) -> dict[str, Any]:
        with open(path, "r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}

    @staticmethod
    def _deep_merge(base: dict, override: dict) -> dict:
        """Recursively merge override into base."""
        result = dict(base)
        for key, value in override.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = Config._deep_merge(result[key], value)
            else:
                result[key] = value
        return result

    def get(self, key: str, default: Any = None) -> Any:
        """Get a top-level config value."""
        return self._raw.get(key, default)

    def is_rule_enabled(self, rule_id: str) -> bool:
        """Check whether a specific rule is enabled.

        Searches all rule categories to find the rule's enabled flag.
        Returns True if the rule isn't found (default on).
        """
        rules_section: dict = self._raw.get("rules", {})
        for category, cat_rules in rules_section.items():
            if isinstance(cat_rules, dict) and rule_id in cat_rules:
                rule_cfg = cat_rules[rule_id]
                if isinstance(rule_cfg, dict):
                    return rule_cfg.get("enabled", True)
                return bool(rule_cfg)
        return True  # unknown rules default to enabled

    def get_rule_config(self, rule_id: str) -> dict[str, Any]:
        """Get the configuration dict for a specific rule, or empty dict."""
        rules_section: dict = self._raw.get("rules", {})
        for category, cat_rules in rules_section.items():
            if isinstance(cat_rules, dict) and rule_id in cat_rules:
                rule_cfg = cat_rules[rule_id]
                if isinstance(rule_cfg, dict):
                    return rule_cfg
        return {}

    def get_rules_enabled_in_category(self, category: str) -> list[str]:
        """Return list of enabled rule IDs in a category."""
        rules_section: dict = self._raw.get("rules", {})
        cat = rules_section.get(category, {})
        if not isinstance(cat, dict):
            return []
        # Remove 'enabled' key which is the category toggle
        return [k for k, v in cat.items() if k != "enabled" and isinstance(v, dict) and v.get("enabled", True)]

    @property
    def config_path(self) -> Optional[str]:
        return self._path

    def generate_default(self, path: str = ".pr-guardian.yml") -> None:
        """Write the default configuration to a file."""
        with open(path, "w", encoding="utf-8") as fh:
            yaml.dump(DEFAULT_CONFIG, fh, default_flow_style=False, sort_keys=False, allow_unicode=True)
