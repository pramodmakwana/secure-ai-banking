"""Checks aimed at how AI-written changes go wrong.

They run on every change, because an AI label is easy to leave off. The label
only decides whether a person must review before merge.
"""

from __future__ import annotations

import ast
import re
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath

AI_TRAILER = re.compile(
    r"^(?:co-authored-by|assisted-by|generated-by):.*"
    r"(?:claude|copilot|cursor|codex|gemini|devin|gpt|aider|\bagent\b)",
    re.IGNORECASE | re.MULTILINE,
)
SUPPRESSION = re.compile(
    r"#\s*nosec\b|nosemgrep|gitleaks:allow|trivy:ignore|#\s*type:\s*ignore|verify\s*=\s*False"
)
TEST_SKIP = re.compile(r"pytest\.(?:mark\.)?(?:skip|skipif|xfail)\b|unittest\.skip")
REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)")


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True
    ).stdout


def matches(path: str, patterns: list[str]) -> bool:
    return any(PurePosixPath(path).full_match(pattern) for pattern in patterns)


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _show(root: Path, ref: str, path: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(root), "show", f"{ref}:{path}"],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout if result.returncode == 0 else ""


def declared_packages(root: Path, ref: str) -> set[str]:
    """Direct dependencies named in *.in requirement files and pyproject.toml."""
    names: set[str] = set()
    for path in _git(root, "ls-tree", "-r", "--name-only", ref).splitlines():
        file = PurePosixPath(path)
        if file.suffix == ".in" and file.name.startswith("requirements"):
            for line in _show(root, ref, path).splitlines():
                if match := REQUIREMENT.match(line.strip()):
                    names.add(normalise(match.group(1)))
        elif file.name == "pyproject.toml":
            project = tomllib.loads(_show(root, ref, path)).get("project", {})
            groups = [project.get("dependencies", [])]
            groups += project.get("optional-dependencies", {}).values()
            for requirement in (item for group in groups for item in group):
                names.add(normalise(REQUIREMENT.match(requirement).group(1)))
    return names


def imported_modules(source: str) -> set[str]:
    modules: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            modules |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            modules.add(node.module.split(".")[0])
    return modules


def _test_names(source: str) -> set[str]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    kinds = (ast.FunctionDef, ast.AsyncFunctionDef)
    return {n.name for n in ast.walk(tree) if isinstance(n, kinds) and n.name.startswith("test")}


def _is_test(path: str) -> bool:
    return PurePosixPath(path).name.startswith("test_")


def _added_lines(root: Path, base: str, head: str) -> list[tuple[str, int, str]]:
    added, path, number = [], "", 0
    for line in _git(root, "diff", "--unified=0", "--no-color", base, head).splitlines():
        if line.startswith("+++ "):
            path = line[6:] if line.startswith("+++ b/") else ""
        elif line.startswith("@@"):
            number = int(re.search(r"\+(\d+)", line).group(1))
        elif line.startswith("+") and path:
            added.append((path, number, line[1:]))
            number += 1
    return added


def inspect_change(root: Path, base: str, head: str, config: dict) -> dict:
    """Compare head with its merge base and return facts for the policy to judge."""
    start = _git(root, "merge-base", base, head).strip()
    messages = _git(root, "log", "--format=%an <%ae>%n%B%x00", f"{start}..{head}")
    # No rename detection, so a moved protected file still counts as changed.
    names = ["diff", "--no-renames", "--name-only", "-z"]
    changed = [path for path in _git(root, *names, start, head).split("\0") if path]

    before, after = declared_packages(root, start), declared_packages(root, head)
    approved = {normalise(name) for name in config["approved_packages"]}
    import_names = {k: normalise(v) for k, v in config.get("import_names", {}).items()}
    first_party = set(config["first_party"])

    undeclared, unparsable, removed_tests = [], [], []
    for path in changed:
        source = _show(root, head, path)
        if PurePosixPath(path).suffix != ".py":
            continue
        if _is_test(path):
            gone = _test_names(_show(root, start, path)) - _test_names(source)
            removed_tests += [f"{path}::{name}" for name in sorted(gone)]
        try:
            modules = imported_modules(source)
        except SyntaxError:
            unparsable.append(path)
            continue
        for module in sorted(modules - set(sys.stdlib_module_names) - first_party):
            if import_names.get(module, normalise(module)) not in after:
                undeclared.append(f"{path}: {module}")

    suppressions, skips = [], []
    for path, number, text in _added_lines(root, start, head):
        if SUPPRESSION.search(text) and not matches(path, config["suppression_exempt"]):
            suppressions.append(f"{path}:{number}")
        if _is_test(path) and TEST_SKIP.search(text):
            skips.append(f"{path}:{number}")

    source_changed = any(matches(path, config["needs_tests"]) for path in changed)
    return {
        "base": start,
        "head": _git(root, "rev-parse", head).strip(),
        "ai_assisted": bool(AI_TRAILER.search(messages)),
        "files": len(changed),
        "protected_paths": [p for p in changed if matches(p, config["protected_paths"])],
        "unapproved_packages": sorted(after - before - approved),
        "undeclared_imports": undeclared,
        "unparsable_files": unparsable,
        "removed_tests": removed_tests,
        "skipped_tests": skips,
        "suppressions": suppressions,
        "missing_tests": source_changed and not any(_is_test(path) for path in changed),
    }
