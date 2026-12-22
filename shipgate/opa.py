"""Run Open Policy Agent. Decisions live in policy/, not in Python."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


def evaluate(policy_dir: Path, query: str, document: dict) -> object:
    result = subprocess.run(
        [
            "opa",
            "eval",
            "--format=json",
            "--stdin-input",
            "--strict-builtin-errors",
            "--data",
            str(policy_dir),
            query,
        ],
        input=json.dumps(document),
        capture_output=True,
        text=True,
        check=False,
    )
    output = json.loads(result.stdout or "{}")
    if result.returncode or not output.get("result"):
        raise RuntimeError(f"policy {query} gave no decision: {result.stdout}{result.stderr}")
    return output["result"][0]["expressions"][0]["value"]
