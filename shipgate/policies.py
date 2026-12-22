"""Check workflows, Kubernetes manifests and Terraform plans against policy/."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from . import opa
from .findings import Finding


class _Loader(yaml.SafeLoader):
    """YAML 1.1 reads the workflow key `on` as true. Keep it as text."""


_Loader.yaml_implicit_resolvers = {
    key: [(tag, regexp) for tag, regexp in values if tag != "tag:yaml.org,2002:bool"]
    for key, values in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_Loader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$"), list("tf"))


def documents(file: Path) -> list[dict]:
    if file.suffix == ".json":
        return [json.loads(file.read_text())]
    return [doc for doc in yaml.load_all(file.read_text(), Loader=_Loader) if doc]


def check(kind: str, policy: Path, files: list[Path], root: Path) -> list[Finding]:
    if not files:
        raise SystemExit(f"No files to check for the {kind} policy")
    found = []
    for file in files:
        path = file.resolve().relative_to(root.resolve()).as_posix()
        for document in documents(file):
            for item in opa.evaluate(policy / kind, f"data.{kind}.deny", document):
                found.append(Finding("policy", item["rule"], "high", item["message"], path))
    return sorted(found, key=lambda f: (f.path, f.rule, f.title))
