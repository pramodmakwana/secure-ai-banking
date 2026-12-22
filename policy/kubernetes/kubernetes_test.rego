package kubernetes_test

import data.kubernetes

container := {
	"name": "app",
	"image": "x/y@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"resources": {"limits": {"cpu": "1", "memory": "1Gi"}},
	"securityContext": {
		"allowPrivilegeEscalation": false,
		"readOnlyRootFilesystem": true,
		"capabilities": {"drop": ["ALL"]},
	},
}

pod := {
	"automountServiceAccountToken": false,
	"securityContext": {"runAsNonRoot": true, "seccompProfile": {"type": "RuntimeDefault"}},
	"containers": [container],
}

deployment(spec) := {"kind": "Deployment", "spec": {"template": {"spec": spec}}}

rules(doc) := names if {
	found := kubernetes.deny with input as doc
	names := {item.rule | some item in found}
}

test_good_deployment if rules(deployment(pod)) == set()

test_other_kinds_are_ignored if rules({"kind": "Service", "spec": {}}) == set()

test_bare_pod_fails_every_default if {
	rules(deployment({"containers": [{"name": "app", "image": "x:latest"}]})) == {
		"image-without-digest", "may-run-as-root", "privilege-escalation", "writable-root",
		"keeps-capabilities", "no-limits", "no-seccomp", "service-account-token",
	}
}

test_container_cannot_override_non_root if {
	bad := object.union(container, {"securityContext": {"runAsNonRoot": false}})
	rules(deployment(object.union(pod, {"containers": [bad]}))) == {"may-run-as-root"}
}

test_init_containers_count if {
	bad := object.union(container, {"securityContext": {"privileged": true}})
	rules(deployment(object.union(pod, {"initContainers": [bad]}))) == {"privileged-container"}
}

test_host_access if {
	rules(deployment(object.union(pod, {"hostNetwork": true}))) == {"host-access"}
	rules(deployment(object.union(pod, {"volumes": [{"hostPath": {"path": "/"}}]}))) == {"host-access"}
}

test_cronjob if {
	doc := {"kind": "CronJob", "spec": {"jobTemplate": {"spec": {"template": {"spec": object.union(pod, {"hostPID": true})}}}}}
	rules(doc) == {"host-access"}
}
