"""Security-focused PR review rules.

Each rule is a function decorated with @rule that takes (files, diffs, config)
and returns a list of Finding objects.
"""

from __future__ import annotations

import re
from typing import Any

from pr_guardian.scanner import Finding, Severity, rule

# ── hardcoded secrets ──────────────────────────────────────────────────────

SECRET_PATTERNS: list[tuple[str, str, str]] = [
    (r'sk-[a-zA-Z0-9]{20,}', "OpenAI API key", "Use environment variables or a secrets manager."),
    (r'sk-[a-zA-Z0-9-]{32,}', "Stripe secret key", "Use environment variables or a secrets manager."),
    (r'ghp_[a-zA-Z0-9]{36}', "GitHub personal access token", "Rotate the token immediately. Use GitHub Actions secrets or a vault."),
    (r'gho_[a-zA-Z0-9]{36}', "GitHub OAuth token", "Rotate the token. Use OAuth flows instead of hardcoded tokens."),
    (r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----', "Private key", "Never commit private keys. Use a secrets manager."),
    (r'(?:password|passwd|pwd)\s*[:=]\s*["\'][^"\']+["\']', "Hardcoded password", "Store passwords in a secrets manager or environment variable."),
    (r'(?:secret|api_key|apikey|auth_token)\s*[:=]\s*["\'][^"\']{8,}["\']', "Hardcoded credential", "Move to environment variables."),
    (r'(?:token)\s*[:=]\s*["\'][a-zA-Z0-9_\-.]{16,}["\']', "Hardcoded token", "Use a secure token storage mechanism."),
    (r'AWS_(?:SECRET_)?ACCESS_KEY_ID?\s*[:=]\s*["\'][^"\']{16,}["\']', "AWS access key", "Use IAM roles or AWS Secrets Manager."),
    (r'-----BEGIN PGP (?:PRIVATE|SECRET) KEY BLOCK-----', "PGP private key", "Never commit PGP private keys."),
    (r'(?:api|API)[-_]?(?:key|KEY)\s*=\s*["\'][a-zA-Z0-9_\-]{16,}["\']', "API key", "Use environment variables for API keys."),
    (r'database_url\s*=\s*["\']postgres(?:ql)?://[^@]+:[^@]+@', "Database connection string with credentials", "Use environment-specific config with secrets."),
]


@rule("hardcoded_secrets", category="security")
def hardcoded_secrets(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect hardcoded secrets, API keys, and tokens in changed files."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings
    for filepath, content in diffs.items():
        if not _is_code_file(filepath):
            continue
        if isinstance(content, list):
            content = "\n".join(line for _, line in content)
        for lineno, line in enumerate(content.splitlines(), 1):
            for pattern, name, suggestion in SECRET_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="hardcoded_secrets",
                        severity=Severity.CRITICAL,
                        file=filepath,
                        line=lineno,
                        message=f"Possible {name} found in source code.",
                        suggestion=suggestion,
                        category="security",
                        snippet=line.strip()[:120],
                    ))
                    break  # one finding per line
    return findings


# ── dangerous imports ──────────────────────────────────────────────────────

@rule("dangerous_imports", category="security")
def dangerous_imports(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect dangerous or unsafe imports and function calls."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings

    dangerous = [
        (r'\bimport\s+pickle\b', "pickle import", "Use JSON or a safer serialization format. If unavoidable, never unpickle untrusted data."),
        (r'\bimport\s+marshal\b', "marshal import", "marshal is not secure against erroneous or malicious data. Use JSON instead."),
        (r'\beval\s*\(', "eval() call", "eval() executes arbitrary code. Use ast.literal_eval() or a parser."),
        (r'\bexec\s*\(', "exec() call", "exec() executes arbitrary code. Avoid dynamic code execution."),
        (r'\bcompile\s*\(.+,\s*["\']exec["\']', "compile() with exec mode", "Review whether dynamic code execution is necessary."),
        (r'subprocess\.(?:call|Popen|run|check_call|check_output)\s*\([^)]*\bshell\s*=\s*True', "subprocess with shell=True", "Avoid shell=True. Pass arguments as a list and use shlex.quote() for user input."),
        (r'os\.system\s*\(', "os.system() call", "os.system() spawns a shell. Use subprocess.run() with a list of arguments instead."),
        (r'os\.popen\s*\(', "os.popen() call", "Deprecated and insecure. Use subprocess.Popen() instead."),
    ]

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            content = "\n".join(line for _, line in file_diff)
        else:
            content = file_diff
        for lineno, line in enumerate(content.splitlines(), 1):
            for pattern, msg, suggestion in dangerous:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="dangerous_imports",
                        severity=Severity.ERROR,
                        file=filepath,
                        line=lineno,
                        message=msg,
                        suggestion=suggestion,
                        category="security",
                        snippet=line.strip()[:120],
                    ))
    return findings


# ── SQL injection ──────────────────────────────────────────────────────────

@rule("sql_injection", category="security")
def sql_injection(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect potential SQL injection via string formatting in queries."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings

    injection_patterns = [
        (r'f["\'].*?(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP)\b.*?\{', "f-string in SQL query"),
        (r'["\'].*?(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP)\b.*?\.format\s*\(', ".format() in SQL query"),
        (r'["\'].*?(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP)\b.*?%\s*\(', "% formatting in SQL query"),
        (r'["\'].*?(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP)\b.*?%\s*\w+', "%s/%d formatting in SQL query"),
        (r'cursor\.execute\s*\(\s*f["\']', "f-string passed to cursor.execute()"),
        (r'cursor\.execute\s*\(\s*["\'].*?(?:\{|\%s|\%d|\%\().*?["\']', "Potential SQL injection in cursor.execute()"),
    ]

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.jsx', '.tsx', '.go', '.java', '.rb', '.php')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            content = "\n".join(line for _, line in file_diff)
        else:
            content = file_diff
        for lineno, line in enumerate(content.splitlines(), 1):
            for pattern, msg in injection_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="sql_injection",
                        severity=Severity.CRITICAL,
                        file=filepath,
                        line=lineno,
                        message=msg,
                        suggestion="Use parameterized queries (e.g., cursor.execute(sql, params)) or an ORM to prevent SQL injection.",
                        category="security",
                        snippet=line.strip()[:120],
                    ))
                    break
    return findings


# ── XSS patterns ───────────────────────────────────────────────────────────

@rule("xss_patterns", category="security")
def xss_patterns(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect potential XSS vulnerabilities in JavaScript/TypeScript code."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings

    xss_risky = [
        (r'\.innerHTML\s*=', "innerHTML assignment", "Use textContent or a DOM sanitization library like DOMPurify."),
        (r'dangerouslySetInnerHTML', "dangerouslySetInnerHTML", "Use a sanitizer like DOMPurify before setting inner HTML."),
        (r'document\.write\s*\(', "document.write()", "Avoid document.write(). Use DOM manipulation methods instead."),
        (r'\.outerHTML\s*=', "outerHTML assignment", "Prefer safer DOM manipulation methods."),
        (r'eval\s*\(\s*.*user', "eval() with user-related input", "Never eval() user input."),
        (r'(?:location\.href|location\.assign|location\.replace)\s*\(.*\+', "URL redirection with concatenation", "Validate and sanitize URLs. Use URL constructor for parsing."),
    ]

    for filepath in files:
        if not filepath.endswith(('.js', '.ts', '.jsx', '.tsx', '.html', '.htm', '.vue', '.svelte')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            content = "\n".join(line for _, line in file_diff)
        else:
            content = file_diff
        for lineno, line in enumerate(content.splitlines(), 1):
            for pattern, msg, suggestion in xss_risky:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="xss_patterns",
                        severity=Severity.ERROR,
                        file=filepath,
                        line=lineno,
                        message=msg,
                        suggestion=suggestion,
                        category="security",
                        snippet=line.strip()[:120],
                    ))
                    break
    return findings


# ── path traversal ─────────────────────────────────────────────────────────

@rule("path_traversal", category="security")
def path_traversal(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect potential path traversal vulnerabilities."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings

    traversal_patterns = [
        (r'os\.path\.join\s*\([^)]*request\.', "os.path.join with request input", "Validate and sanitize paths. Use os.path.realpath() and check the resolved path is within the expected directory."),
        (r'open\s*\([^)]*\+', "open() with string concatenation", "Never construct file paths with user input via concatenation. Use path resolution and validation."),
        (r'pathlib\.Path\s*\([^)]*request\.', "Path() with request input", "Validate resolved paths fall within allowed directories."),
        (r'open\s*\([^)]*\.\./', "open() with relative path traversal", "Use os.path.realpath() and validate against a whitelist of allowed directories."),
    ]

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.jsx', '.tsx', '.go', '.java', '.rb', '.php')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            content = "\n".join(line for _, line in file_diff)
        else:
            content = file_diff
        for lineno, line in enumerate(content.splitlines(), 1):
            for pattern, msg, suggestion in traversal_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="path_traversal",
                        severity=Severity.ERROR,
                        file=filepath,
                        line=lineno,
                        message=msg,
                        suggestion=suggestion,
                        category="security",
                        snippet=line.strip()[:120],
                    ))
                    break
    return findings


# ── weak crypto ────────────────────────────────────────────────────────────

@rule("weak_crypto", category="security")
def weak_crypto(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect use of weak or broken cryptographic algorithms."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings

    weak = [
        (r'\bhashlib\.md5\s*\(', "MD5 hash", "MD5 is cryptographically broken. Use SHA-256 or SHA-3."),
        (r'\bhashlib\.sha1\s*\(', "SHA-1 hash", "SHA-1 is deprecated for security purposes. Use SHA-256 or SHA-3."),
        (r'\bhashlib\.new\s*\(\s*["\']md5["\']', "MD5 via hashlib.new()", "Use SHA-256 instead."),
        (r'\bhashlib\.new\s*\(\s*["\']sha1["\']', "SHA-1 via hashlib.new()", "Use SHA-256 instead."),
        (r'\bCrypto\.Cipher\.DES\b', "DES cipher", "DES is broken. Use AES-256-GCM."),
        (r'\bCrypto\.Cipher\.ARC4\b', "RC4 cipher", "RC4 is broken. Use AES-256-GCM."),
        (r'\bCrypto\.Cipher\.Blowfish\b', "Blowfish cipher", "Blowfish has a 64-bit block size. Use AES instead."),
        (r'\bcryptography\.hazmat\b', "cryptography.hazmat", "Using hazardous materials layer directly. Use the high-level recipes API."),
        (r'random\.randint|random\.random\b', "Insecure RNG for security", "Use secrets module or os.urandom() for cryptographic randomness."),
    ]

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.jsx', '.tsx', '.go', '.java', '.rb')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            content = "\n".join(line for _, line in file_diff)
        else:
            content = file_diff
        for lineno, line in enumerate(content.splitlines(), 1):
            for pattern, msg, suggestion in weak:
                if re.search(pattern, line):
                    findings.append(Finding(
                        rule_id="weak_crypto",
                        severity=Severity.ERROR,
                        file=filepath,
                        line=lineno,
                        message=msg,
                        suggestion=suggestion,
                        category="security",
                        snippet=line.strip()[:120],
                    ))
                    break
    return findings


# ── insecure deserialization ───────────────────────────────────────────────

@rule("insecure_deserialization", category="security")
def insecure_deserialization(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect insecure deserialization patterns."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            content = "\n".join(line for _, line in file_diff)
        else:
            content = file_diff

        for lineno, line in enumerate(content.splitlines(), 1):
            if re.search(r'yaml\.load\s*\(', line) and 'safe_load' not in line:
                findings.append(Finding(
                    rule_id="insecure_deserialization",
                    severity=Severity.ERROR,
                    file=filepath,
                    line=lineno,
                    message="yaml.load() used instead of yaml.safe_load()",
                    suggestion="Use yaml.safe_load() to prevent arbitrary code execution.",
                    category="security",
                    snippet=line.strip()[:120],
                ))
            if re.search(r'pickle\.load', line):
                findings.append(Finding(
                    rule_id="insecure_deserialization",
                    severity=Severity.CRITICAL,
                    file=filepath,
                    line=lineno,
                    message="pickle.load() with untrusted data",
                    suggestion="Never unpickle untrusted data. Use JSON or a schema-validated format.",
                    category="security",
                    snippet=line.strip()[:120],
                ))

    return findings


# ── os command injection ───────────────────────────────────────────────────

@rule("os_command_injection", category="security")
def os_command_injection(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect potential OS command injection vulnerabilities."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.jsx', '.tsx', '.rb', '.php', '.sh', '.bash')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            content = "\n".join(line for _, line in file_diff)
        else:
            content = file_diff

        for lineno, line in enumerate(content.splitlines(), 1):
            if re.search(r'os\.system\s*\(.*f["\']', line) or re.search(r'os\.system\s*\(.*\+', line):
                findings.append(Finding(
                    rule_id="os_command_injection",
                    severity=Severity.CRITICAL,
                    file=filepath,
                    line=lineno,
                    message="os.system() with dynamic input may allow command injection.",
                    suggestion="Use subprocess.run() with a list of arguments and avoid shell=True.",
                    category="security",
                    snippet=line.strip()[:120],
                ))
            if re.search(r'subprocess\..*shell\s*=\s*True.*\{', line):
                findings.append(Finding(
                    rule_id="os_command_injection",
                    severity=Severity.CRITICAL,
                    file=filepath,
                    line=lineno,
                    message="subprocess with shell=True and formatted input may allow injection.",
                    suggestion="Use subprocess with shell=False and pass args as a list.",
                    category="security",
                    snippet=line.strip()[:120],
                ))

    return findings


# ── open redirect ─────────────────────────────────────────────────────────

@rule("open_redirect", category="security")
def open_redirect(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect potential open redirect vulnerabilities."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings

    redirect_patterns = [
        (r'redirect\s*\(\s*request\.', "redirect() with request data"),
        (r'HttpResponseRedirect\s*\(.*request\.', "HttpResponseRedirect with request data"),
        (r'flask\.redirect\s*\(.*request\.', "Flask redirect with request data"),
        (r'res\.redirect\s*\(.*req\.', "Express redirect with request data"),
        (r'RedirectResponse\s*\(.*request\.', "FastAPI RedirectResponse with request data"),
        (r'window\.location\s*=\s*.*params', "JavaScript redirect from URL params"),
    ]

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.jsx', '.tsx', '.go', '.java', '.rb', '.php')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            content = "\n".join(line for _, line in file_diff)
        else:
            content = file_diff

        for lineno, line in enumerate(content.splitlines(), 1):
            for pattern, msg in redirect_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="open_redirect",
                        severity=Severity.WARNING,
                        file=filepath,
                        line=lineno,
                        message=msg,
                        suggestion="Validate redirect URLs against a whitelist of allowed domains. Reject or sanitize URLs that redirect to external sites.",
                        category="security",
                        snippet=line.strip()[:120],
                    ))
                    break
    return findings


# ── debug mode enabled ─────────────────────────────────────────────────────

@rule("debug_mode_enabled", category="security")
def debug_mode_enabled(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect debug mode enabled in production-like settings."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.jsx', '.tsx', '.env', '.cfg', '.ini', '.toml', '.yaml', '.yml', '.json')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            content = "\n".join(line for _, line in file_diff)
        else:
            content = file_diff

        for lineno, line in enumerate(content.splitlines(), 1):
            if re.match(r'^\s*DEBUG\s*=\s*True', line):
                findings.append(Finding(
                    rule_id="debug_mode_enabled",
                    severity=Severity.ERROR,
                    file=filepath,
                    line=lineno,
                    message="DEBUG=True found — this should not be set in production.",
                    suggestion="Use environment-specific settings. Set DEBUG = os.environ.get('DEBUG', 'False').lower() == 'true'.",
                    category="security",
                    snippet=line.strip()[:120],
                ))
            if re.match(r'^\s*debug\s*:\s*true', line, re.IGNORECASE):
                findings.append(Finding(
                    rule_id="debug_mode_enabled",
                    severity=Severity.WARNING,
                    file=filepath,
                    line=lineno,
                    message="debug mode enabled in configuration file.",
                    suggestion="Ensure debug mode is disabled in production environments.",
                    category="security",
                    snippet=line.strip()[:120],
                ))

    return findings


# ── exposed credentials in logs ────────────────────────────────────────────

@rule("exposed_credentials_in_logs", category="security")
def exposed_credentials_in_logs(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect logging of sensitive data like passwords or tokens."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings

    log_sensitive_patterns = [
        r'log(?:ger)?\.(?:info|debug|warn|error|critical)\s*\([^)]*\b(?:password|secret|token|api_key|credential)\b',
        r'console\.log\s*\([^)]*\b(?:password|secret|token|api_key)\b',
        r'print\s*\([^)]*\b(?:password|secret|token|api_key)\b',
        r'logging\.\w+\s*\([^)]*\b(?:password|secret|token)\b',
    ]

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.jsx', '.tsx', '.go', '.java', '.rb')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            content = "\n".join(line for _, line in file_diff)
        else:
            content = file_diff

        for lineno, line in enumerate(content.splitlines(), 1):
            for pattern in log_sensitive_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    findings.append(Finding(
                        rule_id="exposed_credentials_in_logs",
                        severity=Severity.WARNING,
                        file=filepath,
                        line=lineno,
                        message="Sensitive data may be exposed in log output.",
                        suggestion="Never log credentials. Redact sensitive fields before logging, or log only non-sensitive metadata.",
                        category="security",
                        snippet=line.strip()[:120],
                    ))
                    break
    return findings


# ── missing CSRF protection ────────────────────────────────────────────────

@rule("missing_csrf_protection", category="security")
def missing_csrf_protection(files: list[str], diffs: dict[str, str], config: Any) -> list[Finding]:
    """Detect form handlers that may be missing CSRF protection."""
    findings: list[Finding] = []
    if isinstance(diffs, str):
        return findings

    for filepath in files:
        if not filepath.endswith(('.py', '.pyw', '.js', '.ts', '.jsx', '.tsx', '.go', '.java', '.rb', '.php')):
            continue
        file_diff = diffs.get(filepath, "")
        if isinstance(file_diff, list):
            content = "\n".join(line for _, line in file_diff)
        else:
            content = file_diff

        csrf_exempt_pattern = r'@csrf_exempt|csrf_exempt\s*=\s*True|csrfProtection:\s*false|csrf:\s*false'
        lines_with_csrf_exempt: set[int] = set()
        for lineno, line in enumerate(content.splitlines(), 1):
            if re.search(csrf_exempt_pattern, line, re.IGNORECASE):
                lines_with_csrf_exempt.add(lineno - 1)
                lines_with_csrf_exempt.add(lineno)
                lines_with_csrf_exempt.add(lineno + 1)

        for lineno, line in enumerate(content.splitlines(), 1):
            if lineno in lines_with_csrf_exempt:
                continue
            if re.search(r'def\s+\w+.*request.*POST', line, re.IGNORECASE):
                findings.append(Finding(
                    rule_id="missing_csrf_protection",
                    severity=Severity.WARNING,
                    file=filepath,
                    line=lineno,
                    message="POST handler may lack CSRF protection.",
                    suggestion="Ensure CSRF middleware is enabled or add @csrf_protect decorator to this view.",
                    category="security",
                    snippet=line.strip()[:120],
                ))

    return findings


# ── helpers ────────────────────────────────────────────────────────────────

def _is_code_file(filepath: str) -> bool:
    """Check if a file is a code file worth scanning."""
    code_extensions = (
        '.py', '.pyw', '.js', '.ts', '.jsx', '.tsx', '.go', '.java', '.rb',
        '.php', '.c', '.cpp', '.h', '.hpp', '.rs', '.swift', '.kt', '.scala',
        '.yaml', '.yml', '.toml', '.json', '.env', '.ini', '.cfg', '.sh', '.bash',
        '.html', '.htm', '.vue', '.svelte',
    )
    return filepath.endswith(code_extensions) and not filepath.endswith(('.lock', '.min.js', '.min.css'))
