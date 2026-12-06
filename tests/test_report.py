from scanner.report import build_report


def test_passes_with_no_findings():
    report_text, passed = build_report([], [])
    assert passed is True
    assert "PASSED" in report_text


def test_fails_on_any_secret():
    secret_findings = [{"file": "config.js", "line": 3, "rule": "GitHub Token", "preview": "ghp_…789"}]
    report_text, passed = build_report(secret_findings, [])
    assert passed is False
    assert "FAILED" in report_text


def test_fails_on_dependency_at_or_above_threshold():
    dep_findings = [{"ecosystem": "npm", "package": "lodash@4.0.0", "severity": "critical", "detail": "x"}]
    _, passed = build_report([], dep_findings, severity_threshold="high")
    assert passed is False


def test_passes_when_dependency_below_threshold():
    dep_findings = [{"ecosystem": "npm", "package": "lodash@4.0.0", "severity": "low", "detail": "x"}]
    _, passed = build_report([], dep_findings, severity_threshold="high")
    assert passed is True
