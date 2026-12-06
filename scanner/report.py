"""Combines secret and dependency findings into one readable report, and
decides whether the pipeline should pass or fail.

The report is printed to stdout (visible in any CI log) and, when running
inside GitHub Actions, also written to $GITHUB_STEP_SUMMARY so it renders
as a formatted summary on the run's page — not just buried in raw logs.
"""
import os

SEVERITY_RANK = {"low": 0, "moderate": 1, "unknown": 1, "high": 2, "critical": 3}


def _worst_severity(dependency_findings):
    if not dependency_findings:
        return None
    return max(dependency_findings, key=lambda f: SEVERITY_RANK.get(f["severity"], 1))["severity"]


def build_report(secret_findings, dependency_findings, severity_threshold="high"):
    threshold_rank = SEVERITY_RANK.get(severity_threshold, 2)
    failing_deps = [
        f for f in dependency_findings if SEVERITY_RANK.get(f["severity"], 1) >= threshold_rank
    ]
    passed = not secret_findings and not failing_deps

    lines = ["# Gatekeeper security gate", ""]
    lines.append("✅ **PASSED**" if passed else "❌ **FAILED**")
    lines.append("")

    lines.append(f"## Secrets ({len(secret_findings)} found)")
    if secret_findings:
        lines.append("| File | Line | Rule | Preview |")
        lines.append("|---|---|---|---|")
        for f in secret_findings:
            lines.append(f"| `{f['file']}` | {f['line']} | {f['rule']} | `{f['preview']}` |")
    else:
        lines.append("No secrets detected.")
    lines.append("")

    lines.append(
        f"## Dependency vulnerabilities ({len(dependency_findings)} found, "
        f"{len(failing_deps)} at or above `{severity_threshold}`)"
    )
    if dependency_findings:
        lines.append("| Ecosystem | Package | Severity | Detail |")
        lines.append("|---|---|---|---|")
        for f in dependency_findings:
            marker = "⚠️" if f in failing_deps else ""
            lines.append(
                f"| {f['ecosystem']} | `{f['package']}` | {f['severity']} {marker} | {f['detail']} |"
            )
    else:
        lines.append("No known-vulnerable dependencies detected.")
    lines.append("")

    report_text = "\n".join(lines)
    return report_text, passed


def emit_report(report_text):
    print(report_text)
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(report_text + "\n")
