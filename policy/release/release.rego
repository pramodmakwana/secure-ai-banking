# The release decision. Python gathers facts; this file alone says yes or no.
package release

# Rank of each severity, so thresholds can be compared.
rank := {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

decision := {
	"allow": count(deny) == 0,
	"deny": deny,
	"warn": warn,
	"exceptions_used": exceptions_used,
}

stage := input.config.stages[input.stage]

# --- Scans must have run -----------------------------------------------------

deny contains msg if {
	some name in stage.reports
	status := object.get(input.reports, name, "report is missing")
	status != "ok"
	msg := sprintf("Scan '%s' did not complete: %s", [name, status])
}

# --- Findings ----------------------------------------------------------------

label(f) := sprintf("[%s] %s: %s%s (%s)", [f.severity, f.rule, f.title, place(f), f.fingerprint])

place(f) := sprintf(" at %s:%d", [f.path, f.line]) if f.line > 0

place(f) := sprintf(" in %s", [f.path]) if {
	f.line == 0
	f.path != ""
}

place(f) := "" if {
	f.line == 0
	f.path == ""
}

blocking contains f if {
	some f in input.findings
	rank[f.severity] >= rank[input.config.block_at[f.category]]
	not no_fix_yet(f)
}

# A dependency with no released fix gives the developer nothing to do.
# It still shows as a warning, and critical ones still block.
no_fix_yet(f) if {
	f.category in input.config.wait_for_fix
	f.fix == ""
	f.severity != "critical"
}

never_waived(f) if f.category in input.config.never_waive

in_baseline(f) if {
	f.fingerprint in input.baseline
	not never_waived(f)
}

deny contains label(f) if {
	some f in blocking
	not in_baseline(f)
	not excepted(f)
}

warn contains sprintf("Known debt: %s", [label(f)]) if {
	some f in blocking
	in_baseline(f)
}

# One line for all of them. Forty lines nobody can act on would hide the ones that matter.
waiting := {f |
	some f in input.findings
	rank[f.severity] >= rank[input.config.block_at[f.category]]
	no_fix_yet(f)
}

warn contains msg if {
	count(waiting) > 0
	packages := {f.path | some f in waiting}
	msg := sprintf("%d known vulnerabilities have no released fix yet, in: %s", [
		count({f.rule | some f in waiting}),
		concat(", ", sort(packages)),
	])
}

# --- Exceptions --------------------------------------------------------------

day_ns := ((24 * 60) * 60) * 1000000000

date_ns(text) := time.parse_rfc3339_ns(sprintf("%sT00:00:00Z", [text]))

now_ns := time.parse_rfc3339_ns(input.now)

required_fields := {
	"id", "fingerprint", "reason", "owner",
	"approved_by", "approved_on", "expires", "ticket",
}

problem(e) := msg if {
	missing := required_fields - {key | some key, value in e; value != ""}
	count(missing) > 0
	msg := sprintf("is missing %s", [concat(", ", sort(missing))])
} else := "was approved by its own owner" if {
	lower(e.owner) == lower(e.approved_by)
} else := "has expired" if {
	now_ns >= date_ns(e.expires)
} else := "is approved for a future date" if {
	date_ns(e.approved_on) > now_ns
} else := msg if {
	days := (date_ns(e.expires) - date_ns(e.approved_on)) / day_ns
	days > input.config.exception_max_days
	msg := sprintf("lasts %d days, over the limit of %d", [days, input.config.exception_max_days])
}

excepted(f) if {
	some e in input.exceptions
	e.fingerprint == f.fingerprint
	not problem(e)
	not never_waived(f)
}

exceptions_used contains e.id if {
	some e in input.exceptions
	some f in blocking
	e.fingerprint == f.fingerprint
	excepted(f)
}

warn contains msg if {
	some e in input.exceptions
	msg := sprintf("Exception %s %s", [object.get(e, "id", "(no id)"), problem(e)])
}

warn contains msg if {
	some e in input.exceptions
	not problem(e)
	days := (date_ns(e.expires) - now_ns) / day_ns
	days <= 14
	msg := sprintf("Exception %s runs out in %d days", [e.id, ceil(days)])
}

# --- The change itself (pull requests) ---------------------------------------

change := input.change if input.change != null

deny contains "The change report is missing" if {
	stage.needs_change
	input.change == null
}

deny contains sprintf("New package '%s' is not on the approved list", [name]) if {
	some name in change.unapproved_packages
}

deny contains sprintf("Import of a package nobody declared: %s", [item]) if {
	some item in change.undeclared_imports
}

deny contains sprintf("%s is not valid Python", [path]) if some path in change.unparsable_files

deny contains msg if {
	some place in change.suppressions
	msg := sprintf("Scanner warning silenced in code at %s. Use an exception instead", [place])
}

deny contains msg if {
	weakened := array.concat(change.removed_tests, change.skipped_tests)
	count(weakened) > 0
	not human_approved
	msg := sprintf("Tests removed or skipped without a reviewer: %s", [concat(", ", weakened)])
}

deny contains msg if {
	count(change.protected_paths) > 0
	not human_approved
	msg := sprintf("Protected files need a person's approval: %s", [concat(", ", change.protected_paths)])
}

deny contains "AI-assisted change needs a person's approval" if {
	change.ai_assisted
	not human_approved
}

warn contains "Application code changed but no test did" if change.missing_tests

# An approval counts only from a person who did not write the change, on the
# exact commit being judged. An AI review is advice, never an approval.
human_approved if {
	some a in input.approvals
	a.state == "APPROVED"
	a.type == "User"
	a.commit == change.head
	a.login != a.author
	not a.login in input.config.agent_identities
}

# --- The artefact (releases) -------------------------------------------------

artifact_checks := {
	"signature": "The image signature was not verified",
	"provenance": "The build provenance was not verified",
	"sbom": "The SBOM attestation was not verified",
}

deny contains msg if {
	stage.needs_artifact
	some check, msg in artifact_checks
	object.get(verified, check, false) != true
}

deny contains "The image is not identified by digest" if {
	stage.needs_artifact
	not regex.match(`@sha256:[0-9a-f]{64}$`, object.get(verified, "image", ""))
}

default verified := {}

verified := input.artifact if input.artifact != null
