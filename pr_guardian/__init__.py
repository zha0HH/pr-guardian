"""pr-guardian — Smart PR review assistant for open source maintainers.

Scans pull request diffs for security vulnerabilities, code quality issues,
missing tests, and breaking changes. Outputs human-readable and machine-readable
reports in terminal, markdown, JSON, or GitHub comment format.
"""

__version__ = "0.1.0"
__author__ = "PR Guardian Contributors"

from pr_guardian.scanner import Scanner, Finding, Severity
from pr_guardian.config import Config

__all__ = ["Scanner", "Finding", "Severity", "Config", "__version__"]
