from __future__ import annotations

import json

import pytest

from shipgate.findings import Finding, ReportError, deduplicate, load_report

BANDIT = {
    "errors": [],
    "results": [
        {
            "test_id": "B608",
            "issue_severity": "MEDIUM",
            "issue_text": "Possible SQL injection",
            "filename": "./a.py",
            "line_number": 2,
            "issue_cwe": {"id": 89},
        }
    ],
}
SEMGREP = {
    "errors": [],
    "results": [
        {
            "check_id": "security.semgrep.sql-from-string",
            "path": "a.py",
            "start": {"line": 2},
            "extra": {
                "severity": "ERROR",
                "message": "SQL built from a string",
                "metadata": {"cwe": "CWE-89: SQL Injection"},
            },
        }
    ],
}


def load(tmp_path, parser, data):
    file = tmp_path / "report.json"
    file.write_text(data if isinstance(data, str) else json.dumps(data))
    return load_report(parser, parser, file, tmp_path)


def test_two_tools_reporting_one_bug_become_one_finding(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\nrun(f'SELECT {x}')\n")
    found = deduplicate(load(tmp_path, "bandit", BANDIT) + load(tmp_path, "semgrep", SEMGREP))
    assert [(f.tools, f.severity, f.path) for f in found] == [
        (["bandit", "semgrep"], "high", "a.py")
    ]


def test_fingerprint_survives_moving_the_line(tmp_path):
    source = tmp_path / "a.py"
    source.write_text("x = 1\nrun(f'SELECT {x}')\n")
    before = load(tmp_path, "bandit", BANDIT)[0].fingerprint
    source.write_text("x = 1\n\n\nrun(f'SELECT {x}')\n")
    BANDIT["results"][0]["line_number"] = 4
    after = load(tmp_path, "bandit", BANDIT)[0].fingerprint
    BANDIT["results"][0]["line_number"] = 2
    assert before == after


@pytest.mark.parametrize(
    ("parser", "data"),
    [
        ("bandit", "not json"),
        ("bandit", {}),
        ("bandit", {"errors": [{"filename": "a.py"}], "results": []}),
        ("semgrep", {"errors": [{"level": "error"}], "results": []}),
        ("pip-audit", {"dependencies": [{"name": "x", "skip_reason": "not on PyPI"}]}),
        ("gitleaks", {"unexpected": 1}),
        ("trivy", {}),
        ("zap", {"site": []}),
        ("shipgate", {}),
    ],
)
def test_a_broken_report_is_an_error_not_a_clean_scan(tmp_path, parser, data):
    with pytest.raises(ReportError):
        load(tmp_path, parser, data)


def test_missing_report_is_an_error(tmp_path):
    with pytest.raises(ReportError, match="missing"):
        load_report("bandit", "bandit", tmp_path / "none.json", tmp_path)


def test_other_tools(tmp_path):
    trivy = {
        "ArtifactName": "image",
        "Results": [
            {
                "Target": "debian",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-1",
                        "Severity": "HIGH",
                        "PkgName": "libc",
                        "InstalledVersion": "1",
                    }
                ],
                "Misconfigurations": [
                    {"ID": "DS1", "Severity": "HIGH", "Title": "root", "Status": "FAIL"},
                    {"ID": "DS2", "Severity": "HIGH", "Title": "fine", "Status": "PASS"},
                ],
            }
        ],
    }
    assert [(f.category, f.rule, f.fix) for f in load(tmp_path, "trivy", trivy)] == [
        ("container", "CVE-1", ""),
        ("iac", "DS1", ""),
    ]
    audit = {
        "dependencies": [
            {"name": "x", "version": "1", "vulns": [{"id": "PYSEC-1", "fix_versions": ["2"]}]}
        ]
    }
    assert load(tmp_path, "pip-audit", audit)[0].fix == "2"
    alert = {"pluginid": "10021", "riskcode": "2", "name": "Header", "cweid": "693"}
    alert["instances"] = [{"uri": "http://localhost:8080/accounts"}]
    assert load(tmp_path, "zap", {"site": [{"alerts": [alert]}]})[0].path == "/accounts"


def test_different_rules_on_one_line_stay_separate():
    first = Finding("sast", "A", "low", "a", "a.py", 1, "CWE-1")
    second = Finding("sast", "B", "low", "b", "a.py", 1, "CWE-2")
    assert len(deduplicate([first, second])) == 2
