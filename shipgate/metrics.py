"""Numbers that show whether the gate protects releases without slowing them.

Input is a folder of decision.json files, one folder per pipeline run.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import date
from pathlib import Path

import yaml


def summarise(history: Path, exceptions_file: Path, triage_file: Path, today: date) -> dict:
    decisions = [json.loads(f.read_text()) for f in sorted(history.rglob("decision.json"))]
    exceptions = yaml.safe_load(exceptions_file.read_text()) or []
    triage = (yaml.safe_load(triage_file.read_text()) or {}) if triage_file.exists() else {}
    blocked = [d for d in decisions if not d["allowed"]]
    ai = [d for d in decisions if (d["change"] or {}).get("ai_assisted")]
    verdicts = Counter(triage.values())
    judged = verdicts["true"] + verdicts["false"]
    return {
        "runs": len(decisions),
        "blocked": len(blocked),
        "ai_runs": len(ai),
        "ai_blocked": sum(not d["allowed"] for d in ai),
        "failed_scans": sum(s != "ok" for d in decisions for s in d["reports"].values()),
        "false_positive_rate": verdicts["false"] / judged if judged else None,
        "findings_judged": judged,
        "open_exceptions": len(exceptions),
        "expired_exceptions": sum(
            date.fromisoformat(str(e["expires"])) <= today for e in exceptions
        ),
    }


def to_markdown(numbers: dict) -> str:
    def share(part: int, whole: int) -> str:
        return f"{part} of {whole} ({part / whole:.0%})" if whole else "no runs yet"

    rate = numbers["false_positive_rate"]
    judged = numbers["findings_judged"]
    rows = [
        ("Runs blocked", share(numbers["blocked"], numbers["runs"])),
        ("AI-assisted runs blocked", share(numbers["ai_blocked"], numbers["ai_runs"])),
        ("Scans that failed to finish", numbers["failed_scans"]),
        (
            "False positives",
            "nothing triaged yet" if rate is None else f"{rate:.0%} of {judged} judged findings",
        ),
        ("Open exceptions", numbers["open_exceptions"]),
        ("Expired exceptions", numbers["expired_exceptions"]),
    ]
    return (
        "\n".join(["| Measure | Value |", "|---|---|", *(f"| {a} | {b} |" for a, b in rows)]) + "\n"
    )
