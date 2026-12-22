"""Collect the facts, ask the policy, and explain the answer."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

import yaml

from . import opa
from .findings import ReportError, deduplicate, load_report


def _load(file: Path | None, default: object) -> object:
    return yaml.safe_load(file.read_text()) or default if file and file.exists() else default


def decide(
    stage: str,
    root: Path,
    reports: Path,
    trusted: Path,
    change: Path | None = None,
    approvals: Path | None = None,
    artifact: Path | None = None,
    now: datetime | None = None,
) -> dict:
    """Judge `root` with the rules in `trusted`.

    In CI, `trusted` is a checkout of the protected base branch, so a pull
    request cannot loosen the rules that judge it.
    """
    config = _load(trusted / "security/gate.yaml", {})
    findings, status = [], {}
    for name in config["stages"][stage]["reports"]:
        spec = config["reports"][name]
        try:
            findings += load_report(name, spec["parser"], reports / spec["file"], root)
            status[name] = "ok"
        except ReportError as error:
            status[name] = str(error)
    moment = now or datetime.now(UTC)
    document = {
        "stage": stage,
        "now": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "config": config,
        "reports": status,
        "findings": [asdict(item) for item in deduplicate(findings)],
        "baseline": _load(trusted / "security/baseline.yaml", []),
        "exceptions": _load(trusted / "security/exceptions.yaml", []),
        "change": _load(change, None),
        "approvals": _load(approvals, []),
        "artifact": _load(artifact, None),
    }
    result = opa.evaluate(trusted / "policy/release", "data.release.decision", document)
    return {
        "stage": stage,
        "decided_at": document["now"],
        "allowed": result["allow"],
        "blocked_by": sorted(result["deny"]),
        "warnings": sorted(result["warn"]),
        "exceptions_used": sorted(result["exceptions_used"]),
        "reports": status,
        "findings": document["findings"],
        "change": document["change"],
        "artifact": document["artifact"],
    }


def to_markdown(decision: dict) -> str:
    verdict = "PASSED" if decision["allowed"] else "BLOCKED"
    lines = [f"## Release gate: {verdict}", ""]
    if decision["blocked_by"]:
        lines += ["### Fix these to continue", ""]
        lines += [f"- {reason}" for reason in decision["blocked_by"]] + [""]
    if decision["warnings"]:
        lines += ["### Worth a look (not blocking)", ""]
        lines += [f"- {reason}" for reason in decision["warnings"]] + [""]
    if decision["exceptions_used"]:
        lines += [f"Exceptions in use: {', '.join(decision['exceptions_used'])}", ""]
    lines.append(f"{len(decision['reports'])} reports read, {len(decision['findings'])} findings.")
    return "\n".join(lines) + "\n"


def write(decision: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "decision.json").write_text(json.dumps(decision, indent=2) + "\n")
    (out / "decision.md").write_text(to_markdown(decision))
