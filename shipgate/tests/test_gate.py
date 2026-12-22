"""The gate end to end, with the real policy and the real settings."""

from __future__ import annotations

import json
import shutil
from datetime import date
from pathlib import Path

import pytest
import yaml

from shipgate import assess, evidence, gate, metrics

ROOT = Path(__file__).parents[2]
EMPTY = {
    "bandit.json": {"errors": [], "results": []},
    "semgrep.json": {"errors": [], "results": []},
    "pip-audit-app.json": {"dependencies": []},
    "pip-audit-dev.json": {"dependencies": []},
    "gitleaks.json": [],
    "trivy-config.json": {"ArtifactName": "."},
    "trivy-image.json": {"ArtifactName": "image"},
    "zap.json": {"site": [{"alerts": []}]},
    "context.json": {"findings": []},
    "policies.json": {"findings": []},
}


@pytest.fixture
def reports(tmp_path):
    folder = tmp_path / "reports"
    folder.mkdir()
    for name, data in EMPTY.items():
        (folder / name).write_text(json.dumps(data))
    return folder


def test_clean_main_build_passes_and_a_missing_scan_blocks(reports, tmp_path):
    assert gate.decide("main", ROOT, reports, ROOT)["allowed"] is True
    (reports / "zap.json").unlink()
    decision = gate.decide("main", ROOT, reports, ROOT)
    assert decision["blocked_by"] == ["Scan 'zap' did not complete: report is missing"]
    gate.write(decision, tmp_path / "out")
    assert "BLOCKED" in (tmp_path / "out/decision.md").read_text()


def test_release_without_proof_blocks(reports, tmp_path):
    assert len(gate.decide("release", ROOT, reports, ROOT)["blocked_by"]) == 4
    proof = {"image": "x@sha256:" + "a" * 64, "signature": True, "provenance": True, "sbom": True}
    file = tmp_path / "artifact.json"
    file.write_text(json.dumps(proof))
    assert gate.decide("release", ROOT, reports, ROOT, artifact=file)["allowed"] is True


def test_a_change_cannot_loosen_its_own_rules(reports, tmp_path):
    """Rules come from `trusted`, so a waiver inside the judged code is ignored."""
    leak = [{"RuleID": "k", "Commit": "", "File": "a", "StartLine": 1}]
    (reports / "gitleaks.json").write_text(json.dumps(leak))
    judged = tmp_path / "judged"
    shutil.copytree(ROOT / "security", judged / "security")
    loose = yaml.safe_load((judged / "security/gate.yaml").read_text())
    loose["block_at"]["secrets"] = "critical"
    loose["stages"]["main"]["reports"] = []
    (judged / "security/gate.yaml").write_text(yaml.safe_dump(loose))
    assert gate.decide("main", judged, reports, ROOT)["allowed"] is False


def test_evidence_notices_every_kind_of_edit(reports):
    evidence.build(reports, ROOT, "abc", "https://ci.example/1")
    assert evidence.verify(reports) == []
    (reports / "gitleaks.json").write_text("[1]")
    (reports / "zap.json").unlink()
    (reports / "extra.json").write_text("{}")
    assert evidence.verify(reports) == ["extra.json", "gitleaks.json", "zap.json"]


def test_metrics(tmp_path):
    for number, allowed in enumerate([True, False]):
        folder = tmp_path / str(number)
        folder.mkdir()
        decision = {"allowed": allowed, "change": {"ai_assisted": True}, "reports": {"zap": "ok"}}
        (folder / "decision.json").write_text(json.dumps(decision))
    exceptions, triage = tmp_path / "e.yaml", tmp_path / "t.yaml"
    exceptions.write_text("[{expires: 2026-01-01}]")
    triage.write_text("{a: 'true', b: 'false', c: 'true', d: 'true'}")
    numbers = metrics.summarise(tmp_path, exceptions, triage, date(2026, 2, 1))
    assert (numbers["blocked"], numbers["ai_blocked"], numbers["expired_exceptions"]) == (1, 1, 1)
    assert "25% of 4" in metrics.to_markdown(numbers)


def test_empty_repository_scores_zero(tmp_path):
    result = assess.assess(tmp_path, {}, {})
    assert {area["score"] for area in result["areas"].values()} == {0}
    assert "Pin every action" in assess.to_markdown("empty", result)
