"""Pack what the gate saw and decided, so an auditor can check it later."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

MANIFEST = "manifest.json"


def _sha256(file: Path) -> str:
    return hashlib.sha256(file.read_bytes()).hexdigest()


def _files(folder: Path) -> dict[str, str]:
    return {
        file.relative_to(folder).as_posix(): _sha256(file)
        for file in sorted(folder.rglob("*"))
        if file.is_file() and file != folder / MANIFEST
    }


def build(folder: Path, trusted: Path, commit: str, run_url: str) -> dict:
    rules = [f for part in ("policy", "security") for f in (trusted / part).rglob("*")]
    manifest = {
        "commit": commit,
        "run": run_url,
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "rules": {
            file.relative_to(trusted).as_posix(): _sha256(file)
            for file in sorted(rules)
            if file.is_file()
        },
        "files": _files(folder),
    }
    (folder / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def verify(folder: Path) -> list[str]:
    """Return what differs from the manifest: changed, missing or extra files."""
    expected = json.loads((folder / MANIFEST).read_text())["files"]
    actual = _files(folder)
    names = expected.keys() | actual.keys()
    return sorted(name for name in names if expected.get(name) != actual.get(name))
