"""Append-only log where each entry includes the hash of the one before it."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path

START = "0" * 64


def _digest(entry: dict) -> str:
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


class AuditLog:
    def __init__(self, file: Path) -> None:
        file.parent.mkdir(parents=True, exist_ok=True)
        self._file = file
        self._lock = threading.Lock()
        lines = file.read_text().splitlines() if file.exists() else []
        self._last = json.loads(lines[-1])["hash"] if lines else START

    def write(self, **fields: object) -> None:
        with self._lock:
            entry = {"time": datetime.now(UTC).isoformat(), **fields, "previous": self._last}
            entry["hash"] = _digest(entry)
            with self._file.open("a") as out:
                out.write(json.dumps(entry) + "\n")
            self._last = entry["hash"]


def verify(file: Path) -> tuple[int, str]:
    """Return (entries, problem). The problem is empty when the chain is intact."""
    previous = START
    count = 0
    for count, line in enumerate(file.read_text().splitlines(), 1):
        entry = json.loads(line)
        claimed = entry.pop("hash")
        if entry["previous"] != previous or _digest(entry) != claimed:
            return count, f"entry {count} was changed, removed or reordered"
        previous = claimed
    return count, ""
