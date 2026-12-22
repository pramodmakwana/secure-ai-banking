package release_test

import data.release

config := {
	"stages": {
		"pr": {"reports": ["scan"], "needs_change": true, "needs_artifact": false},
		"rel": {"reports": ["scan"], "needs_change": false, "needs_artifact": true},
	},
	"block_at": {"sast": "high", "secrets": "low", "container": "high"},
	"wait_for_fix": ["container"],
	"never_waive": ["secrets"],
	"exception_max_days": 90,
	"agent_identities": ["coding-agent[bot]", "robot-user"],
}

clean_change := {
	"head": "abc", "ai_assisted": false, "protected_paths": [], "unapproved_packages": [],
	"undeclared_imports": [], "unparsable_files": [], "removed_tests": [], "skipped_tests": [],
	"suppressions": [], "missing_tests": false,
}

base := {
	"stage": "pr", "now": "2026-06-01T12:00:00Z", "config": config, "reports": {"scan": "ok"},
	"findings": [], "baseline": [], "exceptions": [], "change": clean_change,
	"approvals": [], "artifact": null,
}

finding := {
	"category": "sast", "rule": "sqli", "severity": "high", "title": "SQL injection",
	"path": "a.py", "line": 3, "fix": "", "fingerprint": "f1",
}

exception := {
	"id": "EX-1", "fingerprint": "f1", "reason": "r", "owner": "ann", "approved_by": "bob",
	"approved_on": "2026-05-20", "expires": "2026-07-20", "ticket": "T-1",
}

approval := {"state": "APPROVED", "type": "User", "commit": "abc", "login": "bob", "author": "ann"}

# Replace whole top-level fields; a plain union would merge the old values back in.
with_(changes) := object.union(object.remove(base, object.keys(changes)), changes)

allowed(changes) if release.decision.allow with input as with_(changes)

test_clean_change_passes if allowed({})

test_missing_scan_blocks if not allowed({"reports": {}})

test_failed_scan_blocks if not allowed({"reports": {"scan": "report is missing"}})

test_missing_change_report_blocks if not allowed({"change": null})

test_high_finding_blocks if not allowed({"findings": [finding]})

test_medium_finding_passes if allowed({"findings": [object.union(finding, {"severity": "medium"})]})

test_baseline_finding_passes if allowed({"findings": [finding], "baseline": ["f1"]})

secret := object.union(finding, {"category": "secrets", "severity": "critical"})

test_secret_cannot_be_waived if {
	not allowed({"findings": [secret], "baseline": ["f1"]})
	not allowed({"findings": [secret], "exceptions": [exception]})
}

unfixed := object.union(finding, {"category": "container"})

test_unfixed_dependency_waits if allowed({"findings": [unfixed]})

test_fixable_dependency_blocks if not allowed({"findings": [object.union(unfixed, {"fix": "2.0"})]})

test_unfixed_critical_blocks if {
	not allowed({"findings": [object.union(unfixed, {"severity": "critical"})]})
}

test_valid_exception_passes if {
	d := release.decision with input as with_({"findings": [finding], "exceptions": [exception]})
	d.allow
	d.exceptions_used == {"EX-1"}
}

bad_exceptions := {
	"expired": {"expires": "2026-06-01"},
	"too long": {"expires": "2026-12-31"},
	"self approved": {"approved_by": "Ann"},
	"no ticket": {"ticket": ""},
	"future": {"approved_on": "2026-06-02"},
	"other finding": {"fingerprint": "f2"},
}

test_bad_exceptions_do_not_help if {
	every change in bad_exceptions {
		not allowed({"findings": [finding], "exceptions": [object.union(exception, change)]})
	}
}

ai := {"change": object.union(clean_change, {"ai_assisted": true})}

test_ai_change_needs_a_person if {
	not allowed(ai)
	allowed(object.union(ai, {"approvals": [approval]}))
}

weak_approvals := {
	"a bot": {"type": "Bot"},
	"an agent with a user account": {"login": "robot-user"},
	"an older commit": {"commit": "old"},
	"the author": {"login": "ann"},
	"only a comment": {"state": "COMMENTED"},
}

test_weak_approvals_do_not_count if {
	every change in weak_approvals {
		not allowed(object.union(ai, {"approvals": [object.union(approval, change)]}))
	}
}

risky := {
	"unapproved_packages": ["fastapi-helperz"],
	"undeclared_imports": ["a.py: magic"],
	"unparsable_files": ["a.py"],
	"suppressions": ["a.py:4"],
}

test_risky_changes_block_even_with_approval if {
	every key, value in risky {
		change := object.union(clean_change, {key: value})
		not allowed({"change": change, "approvals": [approval]})
	}
}

test_weaker_tests_and_protected_files_need_approval if {
	every key in ["removed_tests", "skipped_tests", "protected_paths"] {
		change := object.union(clean_change, {key: ["x"]})
		not allowed({"change": change})
		allowed({"change": change, "approvals": [approval]})
	}
}

digest := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

good_artifact := {
	"image": sprintf("ghcr.io/x/y@%s", [digest]),
	"signature": true, "provenance": true, "sbom": true,
}

test_release_needs_every_proof if {
	allowed({"stage": "rel", "artifact": good_artifact})
	not allowed({"stage": "rel", "artifact": null})
	every key in ["signature", "provenance", "sbom"] {
		not allowed({"stage": "rel", "artifact": object.union(good_artifact, {key: false})})
	}
	not allowed({"stage": "rel", "artifact": object.union(good_artifact, {"image": "ghcr.io/x/y:latest"})})
}
