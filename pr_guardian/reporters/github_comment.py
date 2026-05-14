"""GitHub comment reporter for PR Guardian — posts review results as PR comments."""

from __future__ import annotations

from datetime import datetime, timezone

from pr_guardian.scanner import ScanResult, Severity


class GitHubCommentReporter:
    """Generate GitHub-flavored markdown suitable for PR comment."""

    MAX_COMMENT_LENGTH = 65536

    def render(self, result: ScanResult) -> str:
        """Render the scan result as a GitHub PR comment in GFM format."""
        lines: list[str] = []
        self._add_header(lines, result)
        self._add_summary_table(lines, result)
        if result.findings:
            self._add_findings_gfm(lines, result)
        else:
            lines.append("> ✅ **PR Guardian scan complete — no issues found!**")
        self._add_footer(lines)
        return "\n".join(lines)

    def render_splits(self, result: ScanResult) -> list[str]:
        """Split the report into multiple comments if too long."""
        full = self.render(result)
        if len(full) <= self.MAX_COMMENT_LENGTH:
            return [full]

        parts: list[str] = []
        header = self._render_header_str(result) + self._render_summary_str(result)
        current = header + "\n## Findings (continued)\n\n"
        categories: dict[str, list] = {}
        for f in result.findings:
            categories.setdefault(f.category, []).append(f)

        for cat, findings in categories.items():
            cat_block = f"### {cat.title()} ({len(findings)})\n\n"
            for f in findings:
                cat_block += self._format_finding_gfm(f) + "\n"

            if len(current + cat_block) > self.MAX_COMMENT_LENGTH:
                parts.append(current)
                current = f"## Findings (continued)\n\n{cat_block}"
            else:
                current += cat_block

        current += self._render_footer_str()
        parts.append(current)

        for i, part in enumerate(parts):
            if len(parts) > 1:
                parts[i] = part + f"\n\n---\n*Part {i+1}/{len(parts)} of PR Guardian report*"

        return parts

    def _add_header(self, lines: list[str], result: ScanResult) -> None:
        lines.append(self._render_header_str(result))

    def _render_header_str(self, result: ScanResult) -> str:
        lines: list[str] = []
        score = result.risk_score
        if score >= 50:
            emoji, label = "🔴", "HIGH RISK"
        elif score >= 25:
            emoji, label = "🟡", "MEDIUM RISK"
        else:
            emoji, label = "🟢", "LOW RISK"

        lines.append(f"## {emoji} PR Guardian Review — {label}")
        lines.append("")
        lines.append(f"**Risk Score:** `{score}/100`  |  "
                     f"**Files:** {result.files_scanned}  |  "
                     f"**Rules:** {result.rules_run}  |  "
                     f"**Duration:** {result.duration_seconds:.2f}s")
        lines.append("")
        return "\n".join(lines)

    def _add_summary_table(self, lines: list[str], result: ScanResult) -> None:
        lines.append(self._render_summary_str(result))

    def _render_summary_str(self, result: ScanResult) -> str:
        lines: list[str] = []
        sev_counts = result.by_severity
        if sev_counts:
            lines.append("<details open><summary><strong>📊 Summary by Severity</strong></summary>")
            lines.append("")
            lines.append("| Severity | Count |")
            lines.append("|----------|-------|")
            for sev in [Severity.CRITICAL, Severity.ERROR, Severity.WARNING, Severity.INFO]:
                count = sev_counts.get(sev.value, 0)
                icon = {"critical": "🔴", "error": "🟠", "warning": "🟡", "info": "🔵"}[sev.value]
                if count > 0:
                    lines.append(f"| {icon} {sev.value} | **{count}** |")
            lines.append("")
            lines.append("</details>")
            lines.append("")
        return "\n".join(lines)

    def _add_findings_gfm(self, lines: list[str], result: ScanResult) -> None:
        categories: dict[str, list] = {}
        for f in result.findings:
            categories.setdefault(f.category, []).append(f)

        cat_order = ["security", "breaking", "testing", "quality"]

        for cat in cat_order:
            if cat not in categories:
                continue
            cat_findings = categories[cat]
            cat_title = {"security": "Security", "breaking": "Breaking Changes", "testing": "Testing", "quality": "Code Quality"}[cat]
            lines.append(f"<details><summary><strong>{cat_title} ({len(cat_findings)})</strong></summary>")
            lines.append("")
            for f in cat_findings:
                lines.append(self._format_finding_gfm(f))
            lines.append("</details>")
            lines.append("")

    def _format_finding_gfm(self, f) -> str:
        icon = {"critical": "🔴", "error": "🟠", "warning": "🟡", "info": "🔵"}[f.severity.value]
        location = f"`{f.file}`"
        if f.line > 0:
            location += f":L{f.line}"

        parts = [f"{icon} **[{f.severity.value.upper()}]** {f.rule_id} — {f.message}"]
        parts.append(f"  📁 {location}")
        if f.suggestion:
            parts.append(f"  💡 {f.suggestion}")
        return "\n".join(parts) + "\n"

    def _add_footer(self, lines: list[str]) -> None:
        lines.append(self._render_footer_str())

    def _render_footer_str(self) -> str:
        return "\n---\n*🤖 Automated review by [PR Guardian](https://github.com/pr-guardian/pr-guardian)*\n"
