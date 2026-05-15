"""Rich-powered terminal reporter for PR Guardian."""

from __future__ import annotations

from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box

from pr_guardian.scanner import ScanResult, Severity

SEVERITY_COLORS = {
    Severity.CRITICAL: "bright_red",
    Severity.ERROR: "red",
    Severity.WARNING: "yellow",
    Severity.INFO: "dim",
}

SEVERITY_ICONS = {
    Severity.CRITICAL: "🔴",
    Severity.ERROR: "🟠",
    Severity.WARNING: "🟡",
    Severity.INFO: "🔵",
}


class TerminalReporter:
    """Rich-based terminal output for scan results."""

    def __init__(self, console: Optional[Console] = None) -> None:
        self.console = console or Console()

    def create_progress(self) -> Progress:
        """Create a progress spinner for scanning."""
        return Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=self.console,
        )

    def render(self, result: ScanResult, spinner: Optional[Progress] = None) -> None:
        """Render the complete scan result to the terminal."""
        if spinner:
            spinner.stop()

        self._render_header(result)
        self._render_summary(result)
        if result.findings:
            self._render_findings(result)
        else:
            self.console.print("\n[green]✓ No issues found![/green] The PR looks clean.\n")
        self._render_footer(result)

    def _render_header(self, result: ScanResult) -> None:
        """Render the top banner with risk score."""
        score = result.risk_score
        if score >= 50:
            color = "bright_red"
            emoji = "🔴"
        elif score >= 25:
            color = "yellow"
            emoji = "🟡"
        elif score > 0:
            color = "green"
            emoji = "🟢"
        else:
            color = "bright_green"
            emoji = "✅"

        title = f"{emoji}  PR Guardian Scan  —  Risk Score: {score}/100"
        self.console.print()
        self.console.rule(f"[bold {color}]{title}[/bold {color}]")
        self.console.print()

    def _render_summary(self, result: ScanResult) -> None:
        """Render the summary table."""
        table = Table(title="Scan Summary", box=box.SIMPLE_HEAVY, show_header=True)
        table.add_column("Metric", style="cyan", no_wrap=True)
        table.add_column("Value", style="white")

        table.add_row("Files scanned", str(result.files_scanned))
        table.add_row("Rules executed", str(result.rules_run))
        table.add_row("Total findings", str(result.total_findings))
        table.add_row("Duration", f"{result.duration_seconds:.2f}s")
        table.add_row("Base branch", result.base_branch)

        by_sev = result.by_severity
        sev_parts = []
        for sev in [Severity.CRITICAL, Severity.ERROR, Severity.WARNING, Severity.INFO]:
            count = by_sev.get(sev.value, 0)
            if count > 0:
                sev_parts.append(f"[{SEVERITY_COLORS[sev]}]{sev.value}: {count}[/{SEVERITY_COLORS[sev]}]")
        if sev_parts:
            table.add_row("By severity", "  ".join(sev_parts))

        self.console.print(table)
        self.console.print()

    def _render_findings(self, result: ScanResult) -> None:
        """Render the findings grouped by category."""
        categories: dict[str, list] = {}
        for f in result.findings:
            categories.setdefault(f.category, []).append(f)

        cat_order = ["security", "breaking", "testing", "quality"]
        for cat in cat_order:
            if cat not in categories:
                continue
            cat_findings = categories[cat]
            cat_title = {"security": "Security", "breaking": "Breaking Changes", "testing": "Testing", "quality": "Code Quality"}.get(cat, cat.title())

            self.console.rule(f"[bold]{cat_title} ({len(cat_findings)} findings)[/bold]")
            self.console.print()

            for finding in cat_findings[:20]:
                self._render_single_finding(finding)

            if len(cat_findings) > 20:
                self.console.print(f"  [dim]... and {len(cat_findings) - 20} more findings in this category[/dim]")
            self.console.print()

    def _render_single_finding(self, finding) -> None:
        """Render a single finding."""
        sev_color = SEVERITY_COLORS.get(finding.severity, "white")
        icon = SEVERITY_ICONS.get(finding.severity, "•")

        location = f"{finding.file}"
        if finding.line > 0:
            location += f":{finding.line}"

        self.console.print(f"  {icon} [bold {sev_color}]{finding.severity.value.upper()}[/bold {sev_color}] "
                           f"[cyan]{location}[/cyan]  [white]{finding.message}[/white]")
        if finding.suggestion:
            self.console.print(f"     [dim]→ {finding.suggestion}[/dim]")
        if finding.snippet:
            snippet_display = finding.snippet[:100]
            self.console.print(f"     [dim]   {snippet_display}[/dim]")
        self.console.print()

    def _render_footer(self, result: ScanResult) -> None:
        """Render the scan footer."""
        self.console.rule(style="dim")

        if result.risk_score >= 50:
            self.console.print("[bold red]⚠ High risk — serious issues require attention before merging.[/bold red]")
        elif result.risk_score >= 25:
            self.console.print("[bold yellow]⚡ Medium risk — review findings and address critical/error items.[/bold yellow]")
        elif result.risk_score > 0:
            self.console.print("[green]Low risk — minor findings, consider addressing before merge.[/green]")

        self.console.print()
