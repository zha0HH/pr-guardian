"""CLI entry point for PR Guardian."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import click
from rich.console import Console

from pr_guardian import __version__
from pr_guardian.config import Config
from pr_guardian.git_utils import get_changed_files, get_diff, is_git_repo, get_base_branch, get_added_lines
from pr_guardian.scanner import Scanner, Finding, Severity
from pr_guardian.reporters.terminal import TerminalReporter
from pr_guardian.reporters.markdown import MarkdownReporter
from pr_guardian.reporters.json_reporter import JSONReporter
from pr_guardian.reporters.github_comment import GitHubCommentReporter

console = Console()


class GitUtilsAdapter:
    """Adapter so the Scanner can call git_utils functions with the right parameters."""

    def __init__(self, base_branch: str = "main") -> None:
        self.base_branch = base_branch

    def get_changed_files(self, base_branch: str) -> list[str]:
        return get_changed_files(base_branch)

    def get_diff(self, base_branch: str) -> dict[str, list[tuple[int, str]]]:
        """Return a per-file mapping of (line_number, content) for added lines."""
        return get_added_lines(base_branch)


@click.group()
@click.version_option(version=__version__, prog_name="pr-guardian")
@click.pass_context
def main(ctx: click.Context) -> None:
    """pr-guardian — Smart PR review assistant for open source maintainers.

    Scan pull request diffs for security vulnerabilities, code quality issues,
    missing tests, and breaking changes.
    """
    ctx.ensure_object(dict)


@main.command()
@click.option("--base", "-b", default=None, help="Base branch to diff against (default: auto-detect).")
@click.option("--format", "-f", "output_format", default="terminal",
              type=click.Choice(["terminal", "json", "markdown", "github"]),
              help="Output format.")
@click.option("--config", "-c", "config_path", default=None, help="Path to config file.")
@click.option("--rules", "-r", default=None, help="Comma-separated rule IDs to run (default: all enabled).")
@click.option("--output", "-o", "output_file", default=None, help="Write report to file instead of stdout.")
@click.option("--severity", "-s", default="info",
              type=click.Choice(["info", "warning", "error", "critical"]),
              help="Minimum severity to show.")
@click.option("--fail-on", default=None,
              type=click.Choice(["warning", "error", "critical"]),
              help="Exit with non-zero if findings at this severity or higher exist.")
@click.option("--quiet", "-q", is_flag=True, help="Suppress progress output.")
def check(
    base: Optional[str],
    output_format: str,
    config_path: Optional[str],
    rules: Optional[str],
    output_file: Optional[str],
    severity: str,
    fail_on: Optional[str],
    quiet: bool,
) -> None:
    """Run PR Guardian checks on the current branch.

    Scans changed files against the base branch and reports findings.
    """
    if not is_git_repo():
        console.print("[red]Error:[/red] Not a git repository. Run this command from within a git repo.")
        sys.exit(1)

    if base is None:
        base = get_base_branch()

    cfg = Config(config_path)
    cfg._raw["minimum_severity"] = severity

    rule_list: Optional[list[str]] = None
    if rules:
        rule_list = [r.strip() for r in rules.split(",") if r.strip()]

    git = GitUtilsAdapter(base)
    scanner = Scanner(cfg, git)

    # Run scan
    result = scanner.scan(base_branch=base, enabled_rules=rule_list)

    # Render output
    output: str = ""
    if output_format == "terminal":
        reporter = TerminalReporter(console)
        reporter.render(result)
    elif output_format == "json":
        reporter = JSONReporter()
        output = reporter.render(result)
    elif output_format == "markdown":
        reporter = MarkdownReporter()
        output = reporter.render(result)
    elif output_format == "github":
        reporter = GitHubCommentReporter()
        output = reporter.render(result)

    if output and output_format != "terminal":
        if output_file:
            Path(output_file).write_text(output, encoding="utf-8")
            console.print(f"[green]Report written to {output_file}[/green]")
        else:
            console.print(output)

    # Exit code based on findings
    if fail_on:
        sev_levels = {"info": 0, "warning": 1, "error": 2, "critical": 3}
        threshold = sev_levels.get(fail_on, 0)
        has_issues = any(
            sev_levels.get(f.severity.value, 0) >= threshold
            for f in result.findings
        )
        if has_issues:
            sys.exit(1)


@main.command()
@click.option("--output", "-o", default=".pr-guardian.yml", help="Output file path.")
def init(output: str) -> None:
    """Generate a .pr-guardian.yml configuration file."""
    cfg = Config()
    cfg.generate_default(output)
    console.print(f"[green]✓[/green] Configuration written to [cyan]{output}[/cyan]")
    console.print(f"\n[dim]Edit this file to customize which rules run and their thresholds.[/dim]")


@main.command()
@click.option("--category", "-c", default=None, help="Filter rules by category (security, quality, testing, breaking).")
def rules(category: Optional[str]) -> None:
    """List all available rules with descriptions."""
    rule_descriptions = {
        # Security
        "hardcoded_secrets": "Detect API keys, tokens, passwords, and secrets in source code",
        "dangerous_imports": "Flag unsafe imports (pickle, eval, exec, subprocess with shell=True)",
        "sql_injection": "Detect SQL queries built with string formatting",
        "xss_patterns": "Detect potential XSS vulnerabilities in frontend code",
        "path_traversal": "Detect path construction with unsanitized user input",
        "weak_crypto": "Flag use of MD5, SHA-1, DES, RC4, and other weak crypto",
        "insecure_deserialization": "Detect yaml.load() and pickle.load() with untrusted data",
        "os_command_injection": "Detect os.system() and subprocess calls with dynamic input",
        "open_redirect": "Detect redirect/open redirect vulnerabilities",
        "debug_mode_enabled": "Flag DEBUG=True in configuration files",
        "exposed_credentials_in_logs": "Detect logging of passwords, tokens, and secrets",
        "missing_csrf_protection": "Detect POST handlers potentially missing CSRF protection",
        # Quality
        "file_too_large": "Flag files exceeding a configurable line count threshold",
        "function_too_long": "Detect excessively long functions/methods",
        "todo_fixme": "Count and flag TODO, FIXME, HACK comments",
        "print_statements": "Detect leftover debug print/console.log statements",
        "bare_except": "Flag bare except: clauses",
        "exception_swallowing": "Detect except blocks that silently pass",
        "missing_type_hints": "Flag new Python functions without type annotations",
        "commented_out_code": "Detect large blocks of commented-out code",
        "magic_numbers": "Flag unexplained numeric literals",
        "deeply_nested": "Detect code blocks nested beyond a threshold",
        "import_order": "Check for standard import ordering convention",
        # Testing
        "missing_tests": "Flag source files changed without test file changes",
        "test_file_naming": "Check test file naming conventions",
        "test_coverage_hint": "Flag large new functions without test coverage",
        "skipped_tests": "Detect skipped/disabled tests without reasons",
        "focused_tests": "Detect .only/.focus tests that should not be committed",
        "assertion_count": "Detect test functions with no assertions",
        # Breaking
        "removed_function": "Detect public function removals",
        "changed_signature": "Detect function signature changes",
        "removed_class": "Detect public class removals",
        "changed_return_type": "Detect return type annotation changes",
        "removed_export": "Detect exports removed from __all__ or modules",
        "changed_exception": "Detect exception type changes",
        "renamed_module": "Detect file renames without deprecation shims",
        "api_endpoint_changed": "Detect API route/handler removals or changes",
    }

    categories = ["security", "quality", "testing", "breaking"]
    for cat in categories:
        if category and cat != category:
            continue
        cat_title = {"security": "Security", "quality": "Code Quality", "testing": "Testing", "breaking": "Breaking Changes"}[cat]
        console.print(f"\n[bold cyan]{cat_title} Rules[/bold cyan]")
        console.print("─" * 60)
        cat_rules = {k: v for k, v in rule_descriptions.items() if any(
            r_id in k for r_id in cfg._raw.get("rules", {}).get(cat, {}).keys()
        ) or k in cfg._raw.get("rules", {}).get(cat, {})}
        if not cat_rules:
            # Fallback — show rules we know are in the category
            cat_prefixes = {
                "security": ["hardcoded", "dangerous", "sql_", "xss_", "path_traversal", "weak_crypto",
                            "insecure_deserialization", "os_command", "open_redirect", "debug_mode",
                            "exposed_credentials", "missing_csrf"],
                "quality": ["file_too", "function_too", "todo_fixme", "print_", "bare_except",
                           "exception_", "missing_type", "commented_", "magic_", "deeply_nested", "import_order"],
                "testing": ["missing_tests", "test_file", "test_coverage", "skipped_tests", "focused_tests", "assertion_count"],
                "breaking": ["removed_function", "changed_signature", "removed_class", "changed_return",
                            "removed_export", "changed_exception", "renamed_module", "api_endpoint"],
            }
            cat_rules = {k: v for k, v in rule_descriptions.items()
                        if any(k.startswith(p) for p in cat_prefixes.get(cat, []))}
        for rule_id, desc in cat_rules.items():
            console.print(f"  [green]{rule_id}[/green]")
            console.print(f"    [dim]{desc}[/dim]")


if __name__ == "__main__":
    main()
