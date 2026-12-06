# Regex patterns for secrets that commonly leak into git history. Kept
# narrow and specific on purpose: broad catch-alls ("password = ...") throw
# so many false positives that people learn to ignore the tool entirely,
# which defeats the point of a security gate.

SECRET_PATTERNS = [
    ("AWS Access Key ID", r"AKIA[0-9A-Z]{16}"),
    ("AWS Secret Access Key (assignment)", r"(?i)aws_secret_access_key\s*[:=]\s*['\"][A-Za-z0-9/+=]{40}['\"]"),
    ("GitHub Personal Access Token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
    ("Slack Token", r"xox[baprs]-[0-9A-Za-z-]{10,48}"),
    ("Generic Private Key", r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("Stripe Secret Key", r"sk_live_[0-9A-Za-z]{24,}"),
    ("Google API Key", r"AIza[0-9A-Za-z\-_]{35}"),
    (
        "Generic API key/secret assignment",
        r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]",
    ),
]

# Directories never worth scanning: dependency trees, build output, VCS
# internals. Scanning these wastes time and can flag a vulnerable package's
# own test fixtures as if they were your secrets.
EXCLUDED_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    # Deliberately-vulnerable example files for demoing the gate (see
    # demo/README.md) — excluded so the main branch's own pipeline stays
    # green by default, instead of permanently "failing" on its own demo.
    "demo",
}

# A line can opt out of a false positive by ending with this marker,
# mirroring how real tools (detect-secrets, gitleaks) handle it.
ALLOWLIST_MARKER = "pragma: allowlist secret"
