from __future__ import annotations

import subprocess

import pytest

from shipgate.change import inspect_change

CONFIG = {
    "first_party": ["bank"],
    "needs_tests": ["app/**/*.py"],
    "protected_paths": [".github/**", "**/requirements*"],
    "suppression_exempt": ["**/*.md"],
    "approved_packages": ["fastapi", "pyjwt"],
    "import_names": {"jwt": "pyjwt"},
}
TESTS = "def test_one():\n    assert True\n\n\ndef test_two():\n    assert True\n"


class Repo:
    def __init__(self, root):
        self.root = root
        self.git("init", "-qb", "main")
        self.git("config", "user.email", "dev@example.com")
        self.git("config", "user.name", "Dev")
        self.git("config", "commit.gpgsign", "false")
        self.commit({"requirements.in": "fastapi\n", "app/a.py": "", "app/test_a.py": TESTS})
        self.git("checkout", "-qb", "change")

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

    def commit(self, files, message="Change"):
        for name, text in files.items():
            file = self.root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-qm", message)

    def inspect(self):
        return inspect_change(self.root, "main", "HEAD", CONFIG)


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def test_plain_change_raises_nothing(repo):
    repo.commit({"app/a.py": "import json\nimport fastapi\nfrom bank import x\n"})
    facts = repo.inspect()
    assert facts["missing_tests"] is True
    ignored = {"base", "head", "files", "missing_tests"}
    assert not any(value for key, value in facts.items() if key not in ignored)


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("Fix\n\nCo-Authored-By: Claude <noreply@anthropic.com>", True),
        ("Fix\n\nAssisted-by: GitHub Copilot", True),
        ("Fix the cursor position", False),
        ("Fix\n\nCo-authored-by: Ann <ann@example.com>", False),
    ],
)
def test_ai_label(repo, message, expected):
    repo.commit({"notes.txt": "x"}, message)
    assert repo.inspect()["ai_assisted"] is expected


def test_made_up_package_is_caught(repo):
    repo.commit(
        {"requirements.in": "fastapi\nfastapi-helperz\nPyJWT\n", "app/a.py": "import jwt, magic\n"}
    )
    facts = repo.inspect()
    assert facts["unapproved_packages"] == ["fastapi-helperz"]
    assert facts["undeclared_imports"] == ["app/a.py: magic"]
    assert facts["protected_paths"] == ["requirements.in"]


def test_weakened_tests_are_caught(repo):
    text = "import pytest\n\n\n@pytest.mark.skip\ndef test_one():\n    assert True\n"
    repo.commit({"app/test_a.py": text})
    facts = repo.inspect()
    assert facts["removed_tests"] == ["app/test_a.py::test_two"]
    assert facts["skipped_tests"] == ["app/test_a.py:4"]


def test_deleting_or_moving_a_test_file_counts_as_removal(repo):
    repo.git("rm", "-q", "app/test_a.py")
    repo.git("commit", "-qm", "Tidy")
    assert len(repo.inspect()["removed_tests"]) == 2


def test_silenced_scanner_is_caught_only_outside_docs(repo):
    repo.commit({"app/a.py": "x = 1\ny = eval('1')  # nosec\n", "docs.md": "Never use # nosec\n"})
    assert repo.inspect()["suppressions"] == ["app/a.py:2"]


def test_moving_a_protected_file_is_still_seen(repo):
    repo.git("mv", "requirements.in", "deps.txt")
    repo.git("commit", "-qm", "Move")
    assert repo.inspect()["protected_paths"] == ["requirements.in"]


def test_changes_made_on_main_since_are_not_blamed_on_the_branch(repo):
    repo.commit({"notes.txt": "x"})
    repo.git("checkout", "-q", "main")
    repo.commit({".github/x.yml": "x"})
    repo.git("checkout", "-q", "change")
    assert repo.inspect()["protected_paths"] == []


def test_broken_python_is_reported(repo):
    repo.commit({"app/a.py": "def ("})
    assert repo.inspect()["unparsable_files"] == ["app/a.py"]
