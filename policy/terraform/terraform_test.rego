package terraform_test

import data.terraform

plan(kind, after) := {"resource_changes": [{
	"address": sprintf("%s.x", [kind]), "type": kind, "mode": "managed", "change": {"after": after},
}]}

rules(doc) := names if {
	found := terraform.deny with input as doc
	names := {item.rule | some item in found}
}

policy(statement) := json.marshal({"Statement": [statement]})

trust(sub) := {"assume_role_policy": policy({
	"Effect": "Allow",
	"Action": "sts:AssumeRoleWithWebIdentity",
	"Condition": {"StringEquals": {"token.actions.githubusercontent.com:sub": sub}},
})}

test_exact_oidc_subject if {
	rules(plan("aws_iam_role", trust("repo:o/r:environment:production"))) == set()
}

test_loose_oidc_subject if {
	every sub in ["repo:o/r:*", "repo:o/*:environment:production", "repo:o/r:ref:refs/heads/main"] {
		rules(plan("aws_iam_role", trust(sub))) == {"loose-oidc-trust"}
	}
}

test_missing_oidc_condition if {
	doc := {"assume_role_policy": policy({"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity"})}
	rules(plan("aws_iam_role", doc)) == {"loose-oidc-trust"}
}

test_wildcards if {
	bad := {"policy": policy({"Effect": "Allow", "Action": ["s3:GetObject", "s3:*"], "Resource": "*"})}
	rules(plan("aws_iam_role_policy", bad)) == {"wildcard-iam"}
}

test_mutable_registry if {
	rules(plan("aws_ecr_repository", {"image_tag_mutability": "MUTABLE"})) == {"mutable-image-tags"}
}

test_users if rules(plan("aws_iam_user", {"name": "ci"})) == {"iam-user"}

test_bucket if rules(plan("aws_s3_bucket", {})) == {"bucket-without-public-block"}

test_deleted_resources_are_ignored if rules(plan("aws_iam_user", null)) == set()
