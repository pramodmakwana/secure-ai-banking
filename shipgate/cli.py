"""Command line for the pipeline: python -m shipgate.cli --help"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import yaml

from . import assess, audit, change, context, evidence, gate, mcp_broker, metrics, policies
from .findings import write_report


def _config(trusted: Path) -> dict:
    return yaml.safe_load((trusted / "security/gate.yaml").read_text())


def cmd_change(args: argparse.Namespace) -> int:
    facts = change.inspect_change(args.root, args.base, args.head, _config(args.trusted)["change"])
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(facts, indent=2) + "\n")
    return 0


def cmd_context(args: argparse.Namespace) -> int:
    command = ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    listed = subprocess.run(
        ["git", "-C", str(args.root), *command],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    files = [name for name in listed.split("\0") if name]
    write_report(context.scan(args.root, files, _config(args.trusted)["assistant_files"]), args.out)
    return 0


def cmd_policies(args: argparse.Namespace) -> int:
    found = []
    for kind, files in (
        ("workflows", sorted((args.root / ".github/workflows").glob("*.yml"))),
        ("kubernetes", args.kubernetes),
        ("terraform", args.terraform),
    ):
        found += policies.check(kind, args.trusted / "policy", files, args.root)
    write_report(found, args.out)
    return 0


def cmd_gate(args: argparse.Namespace) -> int:
    decision = gate.decide(
        args.stage,
        args.root.resolve(),
        args.reports,
        args.trusted,
        args.change,
        args.approvals,
        args.artifact,
    )
    gate.write(decision, args.out)
    print(gate.to_markdown(decision))
    return 0 if decision["allowed"] else 1


def cmd_evidence(args: argparse.Namespace) -> int:
    if args.action == "build":
        manifest = evidence.build(args.folder, args.trusted, args.commit, args.run_url)
        print(f"Packed {len(manifest['files'])} files")
        return 0
    differs = evidence.verify(args.folder)
    print("\n".join(f"DIFFERS {name}" for name in differs) or "Evidence is intact")
    return 1 if differs else 0


def cmd_metrics(args: argparse.Namespace) -> int:
    security = args.trusted / "security"
    today = datetime.now(UTC).date()
    numbers = metrics.summarise(
        args.history, security / "exceptions.yaml", security / "triage.yaml", today
    )
    print(metrics.to_markdown(numbers))
    return 0


def cmd_assess(args: argparse.Namespace) -> int:
    if not args.root.is_dir():
        raise SystemExit(f"No such folder: {args.root}")

    def load(file: Path | None) -> dict:
        return (yaml.safe_load(file.read_text()) or {}) if file else {}

    result = assess.assess(args.root, load(args.answers), load(args.target))
    print(assess.to_markdown(args.name or args.root.resolve().name, result))
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    count, problem = audit.verify(args.log)
    print(f"Audit log broken: {problem}" if problem else f"Audit log intact: {count} entries")
    return 1 if problem else 0


def cmd_mcp(args: argparse.Namespace) -> int:
    return mcp_broker.run(args.policy, args.agent, args.root, args.log)


def parser() -> argparse.ArgumentParser:
    top = argparse.ArgumentParser(prog="shipgate", description=__doc__)
    commands = top.add_subparsers(required=True)

    def add(name: str, run, text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text)
        command.set_defaults(run=run)
        command.add_argument("--root", type=Path, default=Path("."), help="code being judged")
        command.add_argument(
            "--trusted", type=Path, default=Path("."), help="checkout that holds the rules"
        )
        return command

    command = add("change", cmd_change, "inspect a change for risks common in AI-written code")
    command.add_argument("--base", required=True)
    command.add_argument("--head", default="HEAD")
    command.add_argument("--out", type=Path, required=True)

    command = add("context", cmd_context, "scan files that coding assistants read")
    command.add_argument("--out", type=Path, required=True)

    command = add("policies", cmd_policies, "check workflows, Kubernetes and Terraform")
    command.add_argument("--kubernetes", type=Path, nargs="*", default=[])
    command.add_argument("--terraform", type=Path, nargs="*", default=[])
    command.add_argument("--out", type=Path, required=True)

    command = add("gate", cmd_gate, "decide whether this may merge or ship")
    command.add_argument("--stage", choices=["pull_request", "main", "release"], required=True)
    command.add_argument("--reports", type=Path, required=True)
    command.add_argument("--change", type=Path)
    command.add_argument("--approvals", type=Path)
    command.add_argument("--artifact", type=Path)
    command.add_argument("--out", type=Path, required=True)

    command = add("evidence", cmd_evidence, "pack or check release evidence")
    command.add_argument("action", choices=["build", "verify"])
    command.add_argument("folder", type=Path)
    command.add_argument("--commit", default="")
    command.add_argument("--run-url", default="")

    command = add("metrics", cmd_metrics, "summarise past gate decisions")
    command.add_argument("history", type=Path)

    command = add("assess", cmd_assess, "score a repository against the target state")
    command.add_argument("--answers", type=Path)
    command.add_argument("--target", type=Path)
    command.add_argument("--name")

    command = add("audit", cmd_audit, "check an MCP audit log")
    command.add_argument("log", type=Path)

    command = add("mcp-proxy", cmd_mcp, "start an MCP server behind the least-privilege broker")
    command.add_argument("--policy", type=Path, default=Path("security/mcp-policy.yaml"))
    command.add_argument("--agent", required=True)
    command.add_argument("--log", type=Path, help=f"default: ROOT/{mcp_broker.LOG}")
    return top


def main() -> int:
    args = parser().parse_args()
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
