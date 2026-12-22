package workflows_test

import data.workflows

sha := "0123456789012345678901234567890123456789"

checkout := {"uses": sprintf("actions/checkout@%s", [sha]), "with": {"persist-credentials": false}}

job(steps) := {"runs-on": "ubuntu-24.04", "permissions": {}, "timeout-minutes": 5, "steps": steps}

flow(steps) := {"on": {"pull_request": null}, "permissions": {}, "jobs": {"a": job(steps)}}

rules(doc) := names if {
	found := workflows.deny with input as doc
	names := {item.rule | some item in found}
}

test_good_workflow if rules(flow([checkout, {"run": "make test"}])) == set()

test_local_reusable_workflow if {
	rules({"on": "push", "permissions": {}, "jobs": {"a": {"uses": "./.github/workflows/x.yml", "permissions": {}}}}) == set()
}

test_tag_is_not_a_pin if rules(flow([{"uses": "aquasecurity/trivy-action@v0.35.0"}])) == {"unpinned-action"}

test_script_injection if {
	rules(flow([{"run": "echo ${{ github.event.pull_request.title }}"}])) == {"script-injection"}
}

test_checkout_token if {
	rules(flow([{"uses": sprintf("actions/checkout@%s", [sha])}])) == {"checkout-keeps-token"}
}

test_triggers if {
	every trigger in ["pull_request_target", {"pull_request_target": null}, ["pull_request_target"]] {
		rules(object.union(object.remove(flow([]), ["on"]), {"on": trigger})) == {"dangerous-trigger"}
	}
}

test_missing_limits if {
	doc := {"on": "push", "jobs": {"a": {"runs-on": "ubuntu-24.04"}}}
	rules(doc) == {"no-top-level-permissions", "job-without-permissions", "job-without-timeout"}
}

test_self_hosted if {
	doc := object.union(flow([]), {"jobs": {"a": {"runs-on": ["self-hosted"]}}})
	rules(doc) == {"self-hosted-pull-request"}
}

test_cloud_key if {
	rules(flow([{"env": {"K": "${{ secrets.AWS_SECRET_ACCESS_KEY }}"}}])) == {"long-lived-cloud-key"}
}
