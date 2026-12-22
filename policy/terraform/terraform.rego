# Rules for `terraform show -json` plans. They judge what will exist after apply.
package terraform

planned contains r if {
	some r in input.resource_changes
	r.mode == "managed"
	r.change.after != null
}

of_type(kind) := [r | some r in planned; r.type == kind]

deny contains {"rule": "mutable-image-tags", "message": msg} if {
	some r in of_type("aws_ecr_repository")
	r.change.after.image_tag_mutability != "IMMUTABLE"
	msg := sprintf("%s must use immutable tags", [r.address])
}

deny contains {"rule": "wildcard-iam", "message": msg} if {
	some r in planned
	some field in ["policy", "inline_policy"]
	some statement in statements(object.get(r.change.after, field, null))
	statement.Effect == "Allow"
	some action in as_list(object.get(statement, "Action", []))
	endswith(action, "*")
	msg := sprintf("%s allows '%s'. List the exact actions", [r.address, action])
}

deny contains {"rule": "loose-oidc-trust", "message": msg} if {
	some r in of_type("aws_iam_role")
	some statement in statements(r.change.after.assume_role_policy)
	"sts:AssumeRoleWithWebIdentity" in as_list(statement.Action)
	not exact_subject(statement)
	msg := sprintf("%s must name one exact repository and environment", [r.address])
}

exact_subject(statement) if {
	subjects := as_list(statement.Condition.StringEquals["token.actions.githubusercontent.com:sub"])
	count(subjects) > 0
	every subject in subjects {
		regex.match(`^repo:[^*]+/[^*]+:environment:[^*]+$`, subject)
	}
}

deny contains {"rule": "iam-user", "message": msg} if {
	some kind in ["aws_iam_user", "aws_iam_access_key"]
	some r in of_type(kind)
	msg := sprintf("%s creates a long-lived identity. Use a role", [r.address])
}

deny contains {"rule": "public-bucket", "message": msg} if {
	some r in of_type("aws_s3_bucket_public_access_block")
	some setting in [
		"block_public_acls", "block_public_policy",
		"ignore_public_acls", "restrict_public_buckets",
	]
	r.change.after[setting] != true
	msg := sprintf("%s must set %s", [r.address, setting])
}

deny contains {"rule": "bucket-without-public-block", "message": msg} if {
	buckets := count(of_type("aws_s3_bucket"))
	blocks := count(of_type("aws_s3_bucket_public_access_block"))
	buckets > blocks
	msg := sprintf("%d buckets but only %d public access blocks", [buckets, blocks])
}

statements(text) := as_list(json.unmarshal(text).Statement) if is_string(text)

as_list(value) := value if is_array(value)

as_list(value) := [value] if not is_array(value)
