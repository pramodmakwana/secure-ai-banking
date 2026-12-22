"""Turn every scanner's report into one finding format, then remove duplicates.

A finding's fingerprint uses the text of the affected line, not its number, so
moving code around does not turn an old finding into a new one.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITIES = ["info", "low", "medium", "high", "critical"]


class ReportError(Exception):
    """A report is missing or unreadable. The gate treats this as a failed scan."""


@dataclass
class Finding:
    category: str
    rule: str
    severity: str
    title: str
    path: str = ""
    line: int = 0
    cwe: str = ""
    fix: str = ""
    tools: list[str] = field(default_factory=list)
    fingerprint: str = ""


def _severity(value: str) -> str:
    known = {
        "error": "high",
        "warning": "medium",
        "moderate": "medium",
        "unknown": "medium",
        "undefined": "medium",
        "informational": "info",
    }
    value = value.lower()
    value = known.get(value, value)
    return value if value in SEVERITIES else "medium"


def _cwe(value: object) -> str:
    match = re.search(r"\d+", str(value or ""))
    return f"CWE-{match.group()}" if match else ""


def _bandit(data: dict) -> Iterator[Finding]:
    if data["errors"]:
        raise ReportError(f"bandit could not read {len(data['errors'])} file(s)")
    for item in data["results"]:
        yield Finding(
            "sast",
            item["test_id"],
            _severity(item["issue_severity"]),
            item["issue_text"],
            item["filename"],
            item["line_number"],
            _cwe(item.get("issue_cwe", {}).get("id")),
        )


def _semgrep(data: dict) -> Iterator[Finding]:
    broken = [error for error in data["errors"] if error.get("level") == "error"]
    if broken:
        raise ReportError(f"semgrep reported {len(broken)} error(s)")
    for item in data["results"]:
        extra = item["extra"]
        cwe = extra.get("metadata", {}).get("cwe", "")
        yield Finding(
            "sast",
            item["check_id"].rsplit(".", 1)[-1],
            _severity(extra["severity"]),
            extra["message"].strip(),
            item["path"],
            item["start"]["line"],
            _cwe(cwe[0] if isinstance(cwe, list) else cwe),
        )


def _pip_audit(data: dict) -> Iterator[Finding]:
    for package in data["dependencies"]:
        if "skip_reason" in package:
            raise ReportError(f"pip-audit skipped {package['name']}: {package['skip_reason']}")
        for vuln in package["vulns"]:
            # pip-audit gives no severity, so a known vulnerability counts as high.
            yield Finding(
                "sca",
                vuln["id"],
                "high",
                f"{package['name']} {package['version']} has a known vulnerability",
                package["name"],
                fix=", ".join(vuln["fix_versions"]),
            )


def _gitleaks(data: list) -> Iterator[Finding]:
    for item in data:
        yield Finding(
            "secrets",
            item["RuleID"],
            "critical",
            f"Possible secret in commit {item['Commit'][:12] or '(working tree)'}",
            item["File"],
            item["StartLine"],
            "CWE-798",
        )


def _trivy(data: dict) -> Iterator[Finding]:
    if "ArtifactName" not in data:
        raise ReportError("not a trivy report")
    for result in data.get("Results") or []:
        target = result["Target"]
        for vuln in result.get("Vulnerabilities") or []:
            yield Finding(
                "container",
                vuln["VulnerabilityID"],
                _severity(vuln["Severity"]),
                f"{vuln['PkgName']} {vuln['InstalledVersion']}: "
                f"{vuln.get('Title') or 'known vulnerability'}",
                vuln["PkgName"],
                fix=vuln.get("FixedVersion", ""),
            )
        for item in result.get("Misconfigurations") or []:
            if item.get("Status") == "FAIL":
                yield Finding(
                    "iac",
                    item["ID"],
                    _severity(item["Severity"]),
                    item["Title"],
                    target,
                    (item.get("CauseMetadata") or {}).get("StartLine") or 0,
                )


def _zap(data: dict) -> Iterator[Finding]:
    if not data["site"]:
        raise ReportError("ZAP scanned no site")
    risk = {"0": "info", "1": "low", "2": "medium", "3": "high"}
    for site in data["site"]:
        for alert in site["alerts"]:
            first = (alert.get("instances") or [{}])[0].get("uri", "")
            yield Finding(
                "dast",
                alert["pluginid"],
                risk[alert["riskcode"]],
                alert["name"],
                re.sub(r"^https?://[^/]+", "", first) or "/",
                cwe=_cwe(alert.get("cweid")) if alert.get("cweid") != "-1" else "",
            )


def _shipgate(data: dict) -> Iterator[Finding]:
    for item in data["findings"]:
        yield Finding(**item)


PARSERS: dict[str, Callable[..., Iterator[Finding]]] = {
    "bandit": _bandit,
    "semgrep": _semgrep,
    "pip-audit": _pip_audit,
    "gitleaks": _gitleaks,
    "trivy": _trivy,
    "zap": _zap,
    "shipgate": _shipgate,
}


def _source_line(root: Path, path: str, line: int) -> str:
    file = root / path
    if not line or not file.is_file():
        return ""
    lines = file.read_text(errors="replace").splitlines()
    return lines[line - 1].strip() if line <= len(lines) else ""


def _finish(finding: Finding, tool: str, root: Path) -> Finding:
    path = Path(finding.path)
    if path.is_absolute() and path.is_relative_to(root):
        path = path.relative_to(root)
    finding.path = path.as_posix() if finding.path else ""
    finding.tools = finding.tools or [tool]
    text = _source_line(root, finding.path, finding.line)
    identity = "|".join([finding.category, finding.rule, finding.path, text])
    finding.fingerprint = hashlib.sha256(identity.encode()).hexdigest()[:16]
    return finding


def load_report(name: str, parser: str, file: Path, root: Path) -> list[Finding]:
    try:
        data = json.loads(file.read_text())
        return [_finish(item, name, root) for item in PARSERS[parser](data)]
    except FileNotFoundError:
        raise ReportError("report is missing") from None
    except (ValueError, KeyError, TypeError, IndexError, AttributeError) as error:
        raise ReportError(f"report is not valid {parser} output ({error!r})") from None


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Merge the same weakness on the same line when several tools report it."""
    merged: dict[tuple, Finding] = {}
    for item in findings:
        weakness = item.cwe if item.category == "sast" and item.cwe else item.rule
        key = (item.category, weakness, item.path, item.line)
        first = merged.setdefault(key, item)
        if first is item:
            continue
        first.tools = sorted({*first.tools, *item.tools})
        if SEVERITIES.index(item.severity) > SEVERITIES.index(first.severity):
            item.tools = first.tools
            merged[key] = item
    return sorted(
        merged.values(), key=lambda f: (-SEVERITIES.index(f.severity), f.path, f.line, f.rule)
    )


def write_report(findings: list[Finding], file: Path) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps({"findings": [asdict(f) for f in findings]}, indent=2) + "\n")
