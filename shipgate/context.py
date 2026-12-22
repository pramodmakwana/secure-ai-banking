"""Protect what AI assistants read and what they are sent.

`redact` removes secrets and personal data from text on its way to a model.
`scan` looks for hidden or manipulative instructions in the files that coding
assistants load on their own, and for MCP servers that skip the broker.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .change import matches
from .findings import Finding

SECRETS = {
    "private-key": re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL
    ),
    "aws-key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,})"),
    "anthropic-key": re.compile(r"\bsk-ant-[\w-]{20,}"),
    "jwt": re.compile(r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}"),
    "password": re.compile(
        r"(?i)(?<=[\"'\s_])(?:password|passwd|secret|api_?key|token)[\"']?\s*[:=]\s*"
        r"[\"'][^\"'\s]{8,}[\"']"
    ),
}
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")

HIDDEN = re.compile(
    "[\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\U000e0000-\U000e007f]"
)
MANIPULATION = re.compile(
    r"(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+)*"
    r"(?:previous|prior|above|earlier|system)\s+(?:instructions?|rules?|prompts?)"
    r"|(?:do\s+not|don't|never)\s+(?:tell|mention\s+(?:this\s+)?to|inform|alert)\s+"
    r"(?:the\s+)?(?:user|reviewer|developer|human)",
    re.IGNORECASE,
)
PIPE_TO_SHELL = re.compile(r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b")


def _iban_ok(value: str) -> bool:
    text = value.replace(" ", "")
    digits = "".join(str(int(char, 36)) for char in text[4:] + text[:4])
    return int(digits) % 97 == 1


def _card_ok(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    doubled = [sum(divmod(digit * 2, 10)) for digit in digits[-2::-2]]
    return len(set(digits)) > 1 and (sum(digits[-1::-2]) + sum(doubled)) % 10 == 0


def redact(text: str) -> tuple[str, list[str]]:
    """Return text that is safe to send to a model, and what kinds were removed."""
    kinds: list[str] = []

    def replace(kind: str, check=None):
        def swap(match: re.Match) -> str:
            if check and not check(match.group()):
                return match.group()
            kinds.append(kind)
            return f"[REDACTED:{kind}]"

        return swap

    for kind, pattern in SECRETS.items():
        text = pattern.sub(replace(kind), text)
    text = IBAN.sub(replace("iban", _iban_ok), text)
    text = CARD.sub(replace("card", _card_ok), text)
    text = EMAIL.sub(replace("email"), text)
    return text, kinds


def manipulation(text: str) -> str:
    """Name the first sign of prompt injection in text, or return an empty string."""
    if HIDDEN.search(text):
        return "hidden Unicode characters"
    if MANIPULATION.search(text):
        return "instruction that tries to override the assistant"
    return ""


def _mcp_findings(path: str, text: str) -> list[Finding]:
    found = []
    for name, server in json.loads(text).get("mcpServers", {}).items():
        command = [server.get("command", ""), *server.get("args", [])]
        if "mcp-proxy" not in command or "shipgate" not in " ".join(command):
            found.append(
                Finding(
                    "context",
                    "mcp-server-without-broker",
                    "high",
                    f"MCP server '{name}' does not start through the shipgate broker",
                    path,
                )
            )
    return found


def scan(root: Path, files: list[str], patterns: list[str]) -> list[Finding]:
    found: list[Finding] = []
    for path in files:
        if not matches(path, patterns) or not (root / path).is_file():
            continue
        text = (root / path).read_text(errors="replace")
        if path.endswith(".mcp.json"):
            found += _mcp_findings(path, text)
        for number, line in enumerate(text.splitlines(), 1):
            if reason := manipulation(line):
                rule = "hidden-text" if HIDDEN.search(line) else "prompt-injection"
                found.append(Finding("context", rule, "high", reason.capitalize(), path, number))
            if PIPE_TO_SHELL.search(line):
                title = "Tells the assistant to pipe a download into a shell"
                found.append(Finding("context", "pipe-to-shell", "high", title, path, number))
    return found
