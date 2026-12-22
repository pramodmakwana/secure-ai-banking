# Rules for GitHub Actions workflow files.
package workflows

deny contains {"rule": "unpinned-action", "message": msg} if {
	some job in input.jobs
	uses := used(job)[_]
	not startswith(uses, "./")
	not regex.match(`^[\w./-]+@[0-9a-f]{40}$`, uses)
	msg := sprintf("Pin '%s' to a full commit SHA", [uses])
}

used(job) := array.concat([uses | uses := steps(job)[_].uses], [uses | uses := job.uses])

deny contains {"rule": "no-top-level-permissions", "message": msg} if {
	object.get(input, "permissions", null) != {}
	msg := "Set 'permissions: {}' at the top and grant rights per job"
}

deny contains {"rule": "job-without-permissions", "message": msg} if {
	some name, job in input.jobs
	not is_object(object.get(job, "permissions", null))
	msg := sprintf("Job '%s' must list its permissions", [name])
}

deny contains {"rule": "job-without-timeout", "message": msg} if {
	some name, job in input.jobs
	not job.uses
	not job["timeout-minutes"]
	msg := sprintf("Job '%s' needs timeout-minutes", [name])
}

deny contains {"rule": "dangerous-trigger", "message": msg} if {
	some trigger in ["pull_request_target", "workflow_run"]
	trigger in triggers
	msg := sprintf("'%s' runs with secrets on input from outside", [trigger])
}

triggers := {t | input.on[t]} if is_object(input.on)

triggers := {t | some t in input.on} if is_array(input.on)

triggers := {input.on} if is_string(input.on)

# Text an outsider controls must reach a script as an environment variable.
deny contains {"rule": "script-injection", "message": msg} if {
	some name, job in input.jobs
	script := steps(job)[_].run
	some expression in regex.find_n(`\$\{\{[^}]*\}\}`, script, -1)
	msg := sprintf("Job '%s' puts %s straight into a script. Pass it through env", [name, expression])
}

deny contains {"rule": "checkout-keeps-token", "message": msg} if {
	some name, job in input.jobs
	some step in steps(job)
	startswith(object.get(step, "uses", ""), "actions/checkout@")
	object.get(object.get(step, "with", {}), "persist-credentials", true) != false
	msg := sprintf("Checkout in job '%s' needs persist-credentials: false", [name])
}

deny contains {"rule": "self-hosted-pull-request", "message": msg} if {
	some name, job in input.jobs
	"pull_request" in triggers
	contains(json.marshal(object.get(job, "runs-on", "")), "self-hosted")
	msg := sprintf("Job '%s' runs pull request code on a self-hosted runner", [name])
}

deny contains {"rule": "long-lived-cloud-key", "message": msg} if {
	some secret in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AZURE_CLIENT_SECRET", "GCP_SA_KEY"]
	contains(json.marshal(input), sprintf("secrets.%s", [secret]))
	msg := sprintf("Replace %s with OpenID Connect", [secret])
}

steps(job) := object.get(job, "steps", [])
