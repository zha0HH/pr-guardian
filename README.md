# PR Guardian

[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Smart PR review assistant for open source maintainers.** Scans pull request diffs for security vulnerabilities, code quality issues, missing tests, and breaking changes — so you can focus on what matters.

## Features

- **Security scanning**: Detect hardcoded secrets, SQL injection, XSS, path traversal, weak crypto, command injection, and more
- **Code quality**: Flag overly large files, long functions, leftover debug prints, bare excepts, magic numbers
- **Testing gaps**: Identify source files without corresponding tests, skipped/focused tests, assertion-free tests
- **Breaking changes**: Spot removed functions, changed signatures, API route changes, and export removals
- **Multiple output formats**: Terminal (rich), JSON, Markdown, GitHub PR comments
- **CI-ready**: Ships with a GitHub Actions workflow that posts review comments on PRs
- **Configurable**: Enable/disable individual rules, set severity thresholds, define ignore patterns

## Quick Start

### Installation

```bash
pip install pr-guardian
```

### Basic usage

```bash
# Scan the current branch against main
pr-guardian check

# Scan against a different base branch
pr-guardian check --base develop

# Output as JSON for programmatic use
pr-guardian check --format json

# Only run security rules
pr-guardian check --rules hardcoded_secrets,dangerous_imports,sql_injection

# Fail the build on critical findings (for CI)
pr-guardian check --fail-on error --format github
```

### Generate a config file

```bash
pr-guardian init
```

This creates `.pr-guardian.yml` in your project root. Edit it to customize which rules run, their thresholds, and ignore patterns.

### List available rules

```bash
pr-guardian rules                  # all rules
pr-guardian rules --category security  # security only
```

## Rule Categories

### Security (12 rules)
Detects security vulnerabilities including hardcoded secrets, dangerous imports, SQL injection, XSS, path traversal, weak cryptography, insecure deserialization, command injection, open redirects, debug mode leaks, credential logging, and missing CSRF protection.

### Code Quality (11 rules)
Checks for file size, function length, TODOs/FIXMEs, leftover debug prints, bare excepts, exception swallowing, missing type hints, commented-out code, magic numbers, deep nesting, and import ordering.

### Testing (6 rules)
Verifies that source changes have corresponding test updates, checks test file naming, flags large untested functions, detects skipped tests without reasons, catches focused tests (`.only`), and finds assertion-free tests.

### Breaking Changes (8 rules)
Detects removed public functions/classes, changed signatures, return type changes, export removals, exception type changes, module renames, and API endpoint changes.

## Configuration

Example `.pr-guardian.yml`:

```yaml
minimum_severity: warning          # Only show warning and above
fail_on: error                     # Exit non-zero on errors
base_branch: main

rules:
  security:
    enabled: true
    hardcoded_secrets:
      enabled: true
    weak_crypto:
      enabled: true
  quality:
    file_too_large:
      enabled: true
      max_lines: 300               # Custom threshold
    missing_type_hints:
      enabled: false               # Disable for this project

ignore_paths:
  - "migrations/"
  - "*.generated.*"
```

## GitHub Actions Integration

Add `.github/workflows/pr-guardian.yml` to your repository:

```yaml
name: PR Guardian
on:
  pull_request:
    types: [opened, synchronize, reopened]

jobs:
  review:
    runs-on: ubuntu-latest
    permissions:
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - run: pip install pr-guardian
      - run: |
          pr-guardian check \
            --base origin/${{ github.event.pull_request.base.ref }} \
            --format github \
            --fail-on error \
            --output report.md
      - uses: marocchino/sticky-pull-request-comment@v2
        with:
          header: pr-guardian
          path: report.md
```

## Output Formats

### Terminal (default)
Color-coded output with risk score, summary table, and findings grouped by category.

### JSON
Machine-readable output suitable for integration with other tools:

```json
{
  "meta": {"tool": "pr-guardian", "risk_score": 42, ...},
  "summary": {"total_findings": 5, ...},
  "findings": [{"rule_id": "...", "severity": "critical", ...}]
}
```

### Markdown
Full markdown report with table of contents, expandable sections, and footer metadata.

### GitHub Comment
GitHub-flavored markdown optimized for PR comments, with collapsible sections and emoji indicators.

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'feat: add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

MIT License. See [LICENSE](LICENSE) for details.

---

Built with Python, [Click](https://click.palletsprojects.com/), [Rich](https://rich.readthedocs.io/), and love for open source maintainers.
