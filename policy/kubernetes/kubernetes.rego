# Rules for rendered Kubernetes manifests, checked before they reach a cluster.
package kubernetes

workloads := {"Deployment", "StatefulSet", "DaemonSet", "Job"}

pod := input.spec.template.spec if input.kind in workloads

pod := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

containers := array.concat(object.get(pod, "initContainers", []), pod.containers)

security(c) := object.get(c, "securityContext", {})

deny contains {"rule": "image-without-digest", "message": msg} if {
	some c in containers
	not regex.match(`@sha256:[0-9a-f]{64}$`, c.image)
	msg := sprintf("Container '%s' must name its image by digest", [c.name])
}

deny contains {"rule": "may-run-as-root", "message": msg} if {
	some c in containers
	object.get(security(c), "runAsNonRoot", object.get(pod, ["securityContext", "runAsNonRoot"], false)) != true
	msg := sprintf("Container '%s' needs runAsNonRoot: true", [c.name])
}

deny contains {"rule": "privilege-escalation", "message": msg} if {
	some c in containers
	object.get(security(c), "allowPrivilegeEscalation", true) != false
	msg := sprintf("Container '%s' needs allowPrivilegeEscalation: false", [c.name])
}

deny contains {"rule": "privileged-container", "message": msg} if {
	some c in containers
	object.get(security(c), "privileged", false) == true
	msg := sprintf("Container '%s' must not be privileged", [c.name])
}

deny contains {"rule": "writable-root", "message": msg} if {
	some c in containers
	object.get(security(c), "readOnlyRootFilesystem", false) != true
	msg := sprintf("Container '%s' needs readOnlyRootFilesystem: true", [c.name])
}

deny contains {"rule": "keeps-capabilities", "message": msg} if {
	some c in containers
	not "ALL" in object.get(security(c), ["capabilities", "drop"], [])
	msg := sprintf("Container '%s' must drop ALL capabilities", [c.name])
}

deny contains {"rule": "adds-capabilities", "message": msg} if {
	some c in containers
	count(object.get(security(c), ["capabilities", "add"], [])) > 0
	msg := sprintf("Container '%s' must not add capabilities", [c.name])
}

deny contains {"rule": "no-limits", "message": msg} if {
	some c in containers
	some resource in ["cpu", "memory"]
	not c.resources.limits[resource]
	msg := sprintf("Container '%s' needs a %s limit", [c.name, resource])
}

deny contains {"rule": "no-seccomp", "message": "The pod needs the RuntimeDefault seccomp profile"} if {
	object.get(pod, ["securityContext", "seccompProfile", "type"], "") != "RuntimeDefault"
}

deny contains {"rule": "service-account-token", "message": msg} if {
	object.get(pod, "automountServiceAccountToken", true) != false
	msg := "The pod must not mount a service account token"
}

deny contains {"rule": "host-access", "message": sprintf("The pod must not use %s", [setting])} if {
	some setting in ["hostNetwork", "hostPID", "hostIPC"]
	pod[setting] == true
}

deny contains {"rule": "host-access", "message": "The pod must not mount host paths"} if {
	pod.volumes[_].hostPath
}
