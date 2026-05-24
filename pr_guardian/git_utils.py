"""Git utilities for PR Guardian — diff retrieval, file listing, hunk parsing."""

from __future__ import annotations

import re
import subprocess
from typing import Optional


def _run_git(args: list[str], cwd: str = ".") -> str:
    """Run a git command and return stdout, or empty string on failure."""
    try:
        result = subprocess.run(
            ["git"] + args,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return result.stdout
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return ""


def get_changed_files(base_branch: str = "main", cwd: str = ".") -> list[str]:
    """Return a list of files changed between *base_branch* and HEAD.

    Args:
        base_branch: The base branch to diff against.
        cwd: Working directory for git commands.

    Returns:
        Sorted list of relative file paths.
    """
    output = _run_git(["diff", "--name-only", f"{base_branch}...HEAD"], cwd=cwd)
    if not output.strip():
        output = _run_git(["diff", "--name-only", f"origin/{base_branch}...HEAD"], cwd=cwd)
    if not output.strip():
        output = _run_git(["diff", "--name-only", "HEAD~1..HEAD"], cwd=cwd)
    files = [f.strip() for f in output.splitlines() if f.strip()]
    return sorted(files)


def get_diff(base_branch: str = "main", cwd: str = ".") -> str:
    """Return the full unified diff between *base_branch* and HEAD.

    Args:
        base_branch: The base branch to diff against.
        cwd: Working directory.

    Returns:
        Unified diff as a string.
    """
    output = _run_git(["diff", f"{base_branch}...HEAD"], cwd=cwd)
    if not output.strip():
        output = _run_git(["diff", f"origin/{base_branch}...HEAD"], cwd=cwd)
    if not output.strip():
        output = _run_git(["diff", "HEAD~1..HEAD"], cwd=cwd)
    return output


def get_file_diff(base_branch: str, filepath: str, cwd: str = ".") -> str:
    """Return the diff for a specific file.

    Args:
        base_branch: The base branch.
        filepath: Relative path to the file.
        cwd: Working directory.

    Returns:
        Diff for the single file.
    """
    return _run_git(["diff", f"{base_branch}...HEAD", "--", filepath], cwd=cwd)


def get_added_lines(base_branch: str = "main", cwd: str = ".") -> dict[str, list[tuple[int, str]]]:
    """Extract added lines from the diff.

    Returns a mapping of filepath -> list of (line_number, line_content).
    """
    diff_text = get_diff(base_branch, cwd=cwd)
    return parse_diff_additions(diff_text)


def parse_diff_additions(diff_text: str) -> dict[str, list[tuple[int, str]]]:
    """Parse unified diff output and return only added lines per file.

    Each entry is (new_line_number, line_text).
    """
    result: dict[str, list[tuple[int, str]]] = {}
    current_file: Optional[str] = None
    current_new_lineno = 0

    for line in diff_text.splitlines():
        file_match = re.match(r"^\+\+\+ b/(.+)", line)
        if file_match:
            current_file = file_match.group(1)
            current_new_lineno = 0
            result.setdefault(current_file, [])
            continue
        hunk_match = re.match(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
        if hunk_match:
            current_new_lineno = int(hunk_match.group(1))
            continue
        if line.startswith("+") and not line.startswith("+++"):
            if current_file:
                result[current_file].append((current_new_lineno, line[1:]))
            current_new_lineno += 1
        elif not line.startswith("-") and not line.startswith("\\"):
            current_new_lineno += 1

    return result


def parse_diff_hunks(diff_text: str) -> dict[str, list[dict]]:
    """Parse unified diff into structured hunks per file.

    Returns a mapping of filepath -> list of hunk dicts. Each hunk has:
        - old_start, old_count
        - new_start, new_count
        - lines: list of (prefix, content) where prefix is '+', '-', or ' '
    """
    result: dict[str, list[dict]] = {}
    current_file: Optional[str] = None
    current_hunk: Optional[dict] = None

    for line in diff_text.splitlines():
        file_match = re.match(r"^\+\+\+ b/(.+)", line)
        if file_match:
            current_file = file_match.group(1)
            current_hunk = None
            result.setdefault(current_file, [])
            continue
        hunk_match = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)", line)
        if hunk_match and current_file:
            current_hunk = {
                "old_start": int(hunk_match.group(1)),
                "old_count": int(hunk_match.group(2) or 1),
                "new_start": int(hunk_match.group(3)),
                "new_count": int(hunk_match.group(4) or 1),
                "heading": hunk_match.group(5).strip(),
                "lines": [],
            }
            result[current_file].append(current_hunk)
            continue
        if current_hunk is not None and line:
            if line.startswith("+") and not line.startswith("+++"):
                current_hunk["lines"].append(("+", line[1:]))
            elif line.startswith("-") and not line.startswith("---"):
                current_hunk["lines"].append(("-", line[1:]))
            elif not line.startswith("\\"):
                prefix = line[0] if line else " "
                current_hunk["lines"].append((prefix, line[1:] if len(line) > 1 else ""))

    return result


def current_branch(cwd: str = ".") -> str:
    """Return the name of the current git branch."""
    output = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=cwd)
    return output.strip() or "unknown"


def is_git_repo(cwd: str = ".") -> bool:
    """Check if the current directory is inside a git repository."""
    output = _run_git(["rev-parse", "--git-dir"], cwd=cwd)
    return bool(output.strip())


def get_base_branch(cwd: str = ".") -> str:
    """Try to detect the default base branch (main or master)."""
    for candidate in ("main", "master"):
        output = _run_git(["rev-parse", "--verify", candidate], cwd=cwd)
        if output.strip():
            return candidate
        output = _run_git(["rev-parse", "--verify", f"origin/{candidate}"], cwd=cwd)
        if output.strip():
            return candidate
    return "main"


def get_file_content_at_head(filepath: str, cwd: str = ".") -> str:
    """Read the content of a file at HEAD."""
    return _run_git(["show", f"HEAD:{filepath}"], cwd=cwd)


def get_blame(filepath: str, cwd: str = ".") -> str:
    """Get git blame output for a file."""
    return _run_git(["blame", "--line-porcelain", filepath], cwd=cwd)
