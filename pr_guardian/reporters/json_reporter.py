"""JSON reporter for machine-readable PR Guardian output."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from pr_guardian.scanner import ScanResult


class JSONReporter:
    """Generate structured JSON output from scan results."""

    def render(self, result: ScanResult) -> str:
        """Render the scan result as a JSON string."""
        data = {
            "meta": {
                "tool": "pr-guardian",
                "version": "0.1.0",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "base_branch": result.base_branch,
                "duration_seconds": result.duration_seconds,
                "risk_score": result.risk_score,
            },
            "summary": {
                "files_scanned": result.files_scanned,
                "rules_run": result.rules_run,
                "total_findings": result.total_findings,
                "by_severity": result.by_severity,
                "by_category": result.by_category,
            },
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity.value,
                    "category": f.category,
                    "file": f.file,
                    "line": f.line,
                    "message": f.message,
                    "suggestion": f.suggestion,
                    "snippet": f.snippet if f.snippet else None,
                }
                for f in result.findings
            ],
        }
        return json.dumps(data, indent=2, ensure_ascii=False)
