import os
import tempfile

from scanner.secret_scan import scan_secrets


def _write(tmp_dir, name, content):
    path = os.path.join(tmp_dir, name)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(content)
    return path


def test_detects_github_token():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "config.js", 'const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";\n')
        findings = scan_secrets(tmp)
        assert len(findings) == 1
        assert findings[0]["rule"] == "GitHub Personal Access Token"


def test_clean_repo_has_no_findings():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "app.py", "def add(a, b):\n    return a + b\n")
        assert scan_secrets(tmp) == []


def test_allowlist_marker_suppresses_match():
    with tempfile.TemporaryDirectory() as tmp:
        _write(
            tmp,
            "config.js",
            'const example = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"; '
            "// pragma: allowlist secret\n",
        )
        assert scan_secrets(tmp) == []


def test_excluded_dirs_are_skipped():
    with tempfile.TemporaryDirectory() as tmp:
        nested = os.path.join(tmp, "node_modules", "some-pkg")
        os.makedirs(nested)
        _write(nested, "bundle.js", 'const t = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";\n')
        assert scan_secrets(tmp) == []


def test_gatekeeperignore_suppresses_whole_file():
    with tempfile.TemporaryDirectory() as tmp:
        _write(tmp, "fixtures.py", 'TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"\n')
        _write(tmp, ".gatekeeperignore", "fixtures.py\n")
        assert scan_secrets(tmp) == []
