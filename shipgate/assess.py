"""Measure a repository's delivery controls against a target state.

Each check looks for evidence in the repository. What a repository can't show,
such as branch protection, comes from an answers file filled in by interview.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .policies import documents


@dataclass
class Check:
    id: str
    area: str
    control: str
    weight: int
    probe: Callable[[Repo], str]
    fix: str


class Repo:
    def __init__(self, root: Path, answers: dict) -> None:
        self.root = root
        self.answers = answers
        self.flows: dict[str, dict] = {}
        for file in sorted((root / ".github/workflows").glob("*.y*ml")):
            self.flows[file.name] = documents(file)[0]
        self.flow_text = "\n".join(
            f.read_text(errors="replace")
            for folder in (".github/workflows", "scripts")
            for f in sorted((root / folder).glob("*"))
            if f.is_file()
        )

    def file(self, *names: str) -> str:
        return next((name for name in names if any(self.root.glob(name))), "")

    def runs(self, pattern: str) -> str:
        match = re.search(pattern, self.flow_text, re.IGNORECASE)
        return f"pipeline uses '{match.group()}'" if match else ""

    def uses(self) -> list[str]:
        found = []
        for flow in self.flows.values():
            for job in flow.get("jobs", {}).values():
                found += [job.get("uses", "")]
                found += [step.get("uses", "") for step in job.get("steps", [])]
        return [item for item in found if item and not item.startswith("./")]

    def pinned(self) -> str:
        actions = self.uses()
        good = [a for a in actions if re.search(r"@[0-9a-f]{40}$", a)]
        return f"all {len(actions)} actions" if actions and len(good) == len(actions) else ""

    def least_privilege(self) -> str:
        jobs = [
            job.get("permissions", flow.get("permissions"))
            for flow in self.flows.values()
            for job in flow.get("jobs", {}).values()
        ]
        listed = jobs and all(isinstance(rights, dict) for rights in jobs)
        return f"{len(jobs)} jobs list their rights" if listed else ""

    def answer(self, key: str) -> str:
        return str(self.answers.get(key) or "")


CHECKS = [
    Check("SC1", "Source control", "Code owners guard sensitive files", 2,
          lambda r: r.file(".github/CODEOWNERS", "CODEOWNERS"), "Add a CODEOWNERS file"),
    Check("SC2", "Source control", "Main branch needs a pull request and passing checks", 3,
          lambda r: r.answer("branch_protection"), "Turn on a branch ruleset for main"),
    Check("CI1", "Pipeline", "Actions are pinned to a commit", 3,
          lambda r: r.pinned(), "Pin every action to a full commit SHA"),
    Check("CI2", "Pipeline", "Jobs have only the rights they need", 3,
          lambda r: r.least_privilege(), "Set permissions per job"),
    Check("CI3", "Pipeline", "Runners are hardened or watched", 1,
          lambda r: r.runs("harden-runner"), "Add runner egress monitoring"),
    Check("SN1", "Scanning", "Static analysis", 2,
          lambda r: r.runs(r"semgrep|bandit|codeql"), "Add SAST to pull requests"),
    Check("SN2", "Scanning", "Dependency scanning", 2,
          lambda r: r.runs(r"pip-audit|osv-scanner|dependency-review|npm audit|trivy fs"),
          "Add dependency scanning"),
    Check("SN3", "Scanning", "Secret scanning", 3,
          lambda r: r.runs(r"gitleaks|trufflehog"), "Add secret scanning"),
    Check("SN4", "Scanning", "Dynamic testing", 1,
          lambda r: r.runs(r"zap\b|zaproxy|nuclei"), "Run ZAP against a test copy of the app"),
    Check("SN5", "Scanning", "Container image scanning", 2,
          lambda r: r.runs(r"trivy image|grype|docker scout"), "Scan the built image"),
    Check("RG1", "Release gate", "Policy decides releases, with expiring exceptions", 3,
          lambda r: r.file("policy/release/*.rego"), "Add a policy-as-code release gate"),
    Check("RG2", "Release gate", "Evidence is kept for every release", 2,
          lambda r: r.runs(r"evidence"), "Save reports and decisions per release"),
    Check("SP1", "Supply chain", "SBOM for every release", 2,
          lambda r: r.runs(r"syft|cyclonedx|sbom"), "Generate an SBOM at build time"),
    Check("SP2", "Supply chain", "Artefacts are signed", 3,
          lambda r: r.runs(r"cosign sign|attest-build-provenance"), "Sign images with cosign"),
    Check("SP3", "Supply chain", "Build provenance", 3,
          lambda r: r.runs(r"attest-build-provenance|slsa-github-generator"),
          "Attest provenance in an isolated build workflow"),
    Check("SP4", "Supply chain", "Dependencies are locked by hash", 2,
          lambda r: "requirement hashes" if any("--hash=" in f.read_text(errors="replace")
          for f in r.root.glob("**/requirements*.txt")) else r.file(
              "**/uv.lock", "**/poetry.lock", "**/package-lock.json"),
          "Lock dependencies with hashes"),
    Check("AI1", "AI-assisted code", "Written rules for coding assistants", 2,
          lambda r: r.file("CLAUDE.md", "AGENTS.md", ".github/copilot-instructions.md"),
          "Write down what assistants may and may not do"),
    Check("AI2", "AI-assisted code", "AI-written changes get extra checks", 3,
          lambda r: r.runs(r"shipgate(?:\.cli)? change"),
          "Check imports, packages and removed tests"),
    Check("AI3", "AI-assisted code", "Agent tools are limited by policy", 3,
          lambda r: r.file("security/mcp-policy.yaml"), "Put a least-privilege broker before MCP"),
    Check("DP1", "Deployment", "Containers do not run as root", 2,
          lambda r: next((f.name for f in r.root.glob("**/Dockerfile")
          if re.search(r"^USER\s+(?!root|0\b)|:nonroot", f.read_text(), re.M)), ""),
          "Add a non-root USER"),
    Check("DP2", "Deployment", "The cluster refuses unsigned images", 3,
          lambda r: r.file("deploy/admission/*.yaml"), "Verify signatures at admission"),
    Check("DP3", "Deployment", "Infrastructure is code", 2,
          lambda r: r.file("**/*.tf", "**/Pulumi.yaml", "**/template.yaml"),
          "Move it to Terraform"),
]  # fmt: skip


def assess(root: Path, answers: dict, target: dict) -> dict:
    repo = Repo(root, answers)
    rows = [
        {
            "id": check.id,
            "area": check.area,
            "control": check.control,
            "weight": check.weight,
            "evidence": check.probe(repo),
            "fix": check.fix,
        }
        for check in CHECKS
    ]
    areas = {}
    for area in dict.fromkeys(check.area for check in CHECKS):
        mine = [row for row in rows if row["area"] == area]
        total = sum(row["weight"] for row in mine)
        got = sum(row["weight"] for row in mine if row["evidence"])
        areas[area] = {"score": round(100 * got / total), "target": target.get(area, 100)}
    return {"areas": areas, "checks": rows}


def to_markdown(name: str, result: dict) -> str:
    lines = [f"# Delivery assessment: {name}", "", "| Area | Now | Target |", "|---|---|---|"]
    for area, value in result["areas"].items():
        lines.append(f"| {area} | {value['score']}% | {value['target']}% |")
    gaps = sorted(
        (row for row in result["checks"] if not row["evidence"]), key=lambda row: -row["weight"]
    )
    lines += ["", "## Gaps, most important first", ""]
    lines += [f"1. **{row['control']}** ({row['id']}): {row['fix']}." for row in gaps] or ["None."]
    lines += ["", "## Evidence", "", "| Control | Evidence |", "|---|---|"]
    lines += [
        f"| {row['control']} | {row['evidence'] or 'not found'} |" for row in result["checks"]
    ]
    return "\n".join(lines) + "\n"
