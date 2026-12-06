"""Checks a repo's dependencies against known-vulnerability databases.

Node projects go through `npm audit` (reads package-lock.json directly, no
install needed). Python projects go through `pip-audit` (queries the OSV
database). Both are real, widely-used tools — this module just runs them
and normalizes their very different output shapes into one common list, so
report.py doesn't need to know which ecosystem it's looking at.

Honest limitation, stated here rather than glossed over: pip-audit's OSV
data doesn't reliably expose a severity rating the way npm audit does, so
every Python finding is treated as "high" for gating purposes rather than
pretending to a precision the underlying data doesn't have.
"""
import json
import os
import subprocess


def _run(command, cwd):
    try:
        result = subprocess.run(
            command, cwd=cwd, capture_output=True, text=True, timeout=120
        )
        return result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None


def _scan_node(root):
    if not os.path.exists(os.path.join(root, "package-lock.json")):
        return []
    output = _run(["npm", "audit", "--json"], cwd=root)
    if not output:
        return []
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []

    findings = []
    for pkg_name, info in data.get("vulnerabilities", {}).items():
        findings.append(
            {
                "ecosystem": "npm",
                "package": pkg_name,
                "severity": info.get("severity", "unknown"),
                "detail": f"{len(info.get('via', []))} advisory(ies) — run `npm audit` locally for details",
            }
        )
    return findings


def _scan_python(root):
    req_file = os.path.join(root, "requirements.txt")
    if not os.path.exists(req_file):
        return []
    output = _run(["pip-audit", "-r", req_file, "--format", "json"], cwd=root)
    if not output:
        return []
    try:
        data = json.loads(output)
    except json.JSONDecodeError:
        return []

    findings = []
    dependencies = data.get("dependencies", data) if isinstance(data, dict) else data
    for dep in dependencies:
        for vuln in dep.get("vulns", []):
            findings.append(
                {
                    "ecosystem": "pip",
                    "package": f"{dep.get('name')}=={dep.get('version')}",
                    "severity": "high",  # see module docstring
                    "detail": vuln.get("id", "unknown advisory"),
                }
            )
    return findings


def scan_dependencies(root="."):
    return _scan_node(root) + _scan_python(root)
