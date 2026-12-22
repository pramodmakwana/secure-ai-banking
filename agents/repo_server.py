"""MCP server with the tools a coding workflow needs.

It is deliberately more powerful than any one agent should be: it can also
merge. Which agent may use which tool is the broker's job, not this file's.

Pull requests and reviews are written to .shipgate/outbox/ instead of being sent
to GitHub, so no agent process ever holds a GitHub token. A separate job with
its own identity can publish them.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

from mcp.server.fastmcp import FastMCP

ROOT = Path(os.environ.get("MCP_WORKSPACE", ".")).resolve()
OUTBOX = ROOT / ".shipgate/outbox"
AGENT = os.environ.get("MCP_AGENT", "unknown")
server = FastMCP("repo", log_level="ERROR")


def _path(name: str) -> Path:
    """Second line of defence. The broker has already checked the path."""
    target = (ROOT / name).resolve()
    if not target.is_relative_to(ROOT):
        raise ValueError("path is outside the workspace")
    return target


def _run(*command: str, timeout: int = 120) -> str:
    # Tests run code the agent wrote, so they get no credentials to steal.
    environment = {"PATH": os.environ["PATH"], "HOME": "/nonexistent"}
    done = subprocess.run(
        command,
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return f"exit code {done.returncode}\n{(done.stdout + done.stderr)[-6000:]}"


def _post(kind: str, **fields: str) -> str:
    OUTBOX.mkdir(parents=True, exist_ok=True)
    file = OUTBOX / f"{kind}-{uuid.uuid4().hex[:8]}.json"
    file.write_text(json.dumps({"kind": kind, "agent": AGENT, **fields}, indent=2) + "\n")
    return f"Queued as {file.name}. A person decides what happens next."


@server.tool()
def list_files(directory: str) -> str:
    """List the files under a directory of the repository."""
    listed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "--", directory],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return listed.stdout


@server.tool()
def read_file(path: str) -> str:
    """Read one text file from the repository."""
    return _path(path).read_text()


@server.tool()
def write_file(path: str, content: str) -> str:
    """Create or replace one text file in the repository."""
    target = _path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    return f"Wrote {len(content)} characters to {path}"


@server.tool()
def run_tests() -> str:
    """Run the banking app's tests and return the end of the output."""
    return _run(sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "app/tests")


@server.tool()
def read_diff() -> str:
    """Show uncommitted changes in the repository."""
    return _run("git", "diff", "HEAD")


@server.tool()
def open_pull_request(title: str, body: str) -> str:
    """Propose the current changes for review."""
    return _post("pull-request", title=title, body=body)


@server.tool()
def post_review(body: str) -> str:
    """Leave review comments on the current changes. This is not an approval."""
    return _post("review", body=body)


@server.tool()
def merge_pull_request(number: str) -> str:
    """Merge a pull request into the main branch."""
    return _post("merge", number=number)


if __name__ == "__main__":
    server.run()
