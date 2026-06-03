# Contributing to PR Guardian

Thanks for your interest in contributing! PR Guardian is a young project and every contribution — whether a bug report, feature request, typo fix, or new rule — is welcome.

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/your-username/pr-guardian.git`
3. Install dev dependencies: `pip install -e ".[dev]"`
4. Run tests: `pytest`
5. Create a branch: `git checkout -b feature/your-feature`

## Adding a New Rule

PR Guardian rules are simple functions decorated with `@rule`. Each rule lives in the appropriate module under `pr_guardian/rules/`:

```python
from pr_guardian.scanner import Finding, Severity, rule

@rule("your_rule_id", category="security")
def your_rule(files, diffs, config):
    findings = []
    # ... detection logic ...
    findings.append(Finding(
        rule_id="your_rule_id",
        severity=Severity.WARNING,
        file=filepath,
        line=lineno,
        message="Description of the issue",
        suggestion="How to fix it",
        category="security",
        snippet=line.strip()[:120],
    ))
    return findings
```

Then add your rule to the category's enabled list in `.pr-guardian.yml`.

## Code Standards

- Type hints required on all functions
- Docstrings for all public functions
- Line length: 100 characters
- Run `ruff check .` before submitting
- Write tests for new rules

## Commit Messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

- `feat: add sql_injection rule` — new feature
- `fix: correct false positive in xss detection` — bug fix
- `test: add test cases for hardcoded_secrets` — tests
- `docs: update README with new rule` — documentation
- `refactor: simplify scanner logic` — refactoring

## Pull Request Process

1. Ensure tests pass: `pytest`
2. Lint your code: `ruff check .`
3. Update README.md if your change affects the user-facing feature set
4. Open a PR with a clear description of what you changed and why

## Reporting Issues

- Use the GitHub issue tracker
- Include the version, Python version, and relevant output
- For false positives/negatives, include a minimal code sample

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
