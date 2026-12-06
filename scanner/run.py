#!/usr/bin/env python3
"""Entry point: runs every check against a target directory and exits
non-zero if the security gate fails, so a CI pipeline step can block on it.

Usage:
    python -m scanner.run --target-dir . --severity-threshold high
"""
import argparse
import sys

from .secret_scan import scan_secrets
from .dependency_scan import scan_dependencies
from .report import build_report, emit_report


def main():
    parser = argparse.ArgumentParser(description="Gatekeeper security gate")
    parser.add_argument("--target-dir", default=".", help="Repo root to scan")
    parser.add_argument(
        "--severity-threshold",
        default="high",
        choices=["low", "moderate", "high", "critical"],
        help="Minimum dependency-vulnerability severity that fails the gate",
    )
    args = parser.parse_args()

    secret_findings = scan_secrets(args.target_dir)
    dependency_findings = scan_dependencies(args.target_dir)
    report_text, passed = build_report(secret_findings, dependency_findings, args.severity_threshold)
    emit_report(report_text)

    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
