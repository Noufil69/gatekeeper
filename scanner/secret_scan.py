"""Scans tracked files in a repo for accidentally committed secrets.

Walks the filesystem (not `git log`, so it only catches what's in the
current working tree — a conscious scope limit, not an oversight: scanning
full git history is a different, heavier tool). Skips binary files and
known noisy directories, and respects an inline allowlist marker for
documented false positives.
"""
import fnmatch
import os
import re

from .patterns import SECRET_PATTERNS, EXCLUDED_DIRS, ALLOWLIST_MARKER

COMPILED_PATTERNS = [(name, re.compile(pattern)) for name, pattern in SECRET_PATTERNS]

IGNORE_FILE_NAME = ".gatekeeperignore"


def _load_ignore_patterns(root):
    """Path-level allowlist, for files that legitimately contain
    secret-shaped strings on purpose (test fixtures being the main case) —
    the inline per-line marker doesn't help when the string spans a
    multi-line literal or the "secret" is the whole point of the file."""
    ignore_path = os.path.join(root, IGNORE_FILE_NAME)
    if not os.path.exists(ignore_path):
        return []
    with open(ignore_path, "r", encoding="utf-8") as handle:
        return [
            line.strip()
            for line in handle
            if line.strip() and not line.strip().startswith("#")
        ]


def _is_ignored(rel_path, ignore_patterns):
    return any(fnmatch.fnmatch(rel_path, pattern) for pattern in ignore_patterns)


def _iter_text_files(root):
    ignore_patterns = _load_ignore_patterns(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for filename in filenames:
            path = os.path.join(dirpath, filename)
            rel_path = os.path.relpath(path, root)
            if _is_ignored(rel_path, ignore_patterns):
                continue
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    yield path, handle.readlines()
            except (UnicodeDecodeError, PermissionError, OSError):
                continue  # binary or unreadable — not something we can scan line-by-line


def _redact(line, match):
    """Shows enough of the match to confirm it's real without printing the
    whole secret into CI logs, which would otherwise leak it a second time."""
    start, end = match.span()
    secret = line[start:end]
    if len(secret) <= 8:
        return secret[:2] + "…" + secret[-2:]
    return secret[:4] + "…" + secret[-4:]


def scan_secrets(root="."):
    findings = []
    for path, lines in _iter_text_files(root):
        for line_no, line in enumerate(lines, start=1):
            if ALLOWLIST_MARKER in line:
                continue
            for name, pattern in COMPILED_PATTERNS:
                match = pattern.search(line)
                if match:
                    findings.append(
                        {
                            "file": os.path.relpath(path, root),
                            "line": line_no,
                            "rule": name,
                            "preview": _redact(line, match),
                        }
                    )
    return findings
