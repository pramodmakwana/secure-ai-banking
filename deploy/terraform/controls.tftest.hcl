# Runs with a stand-in for AWS, so it needs no account and creates nothing.
mock_provider "aws" {
  mock_resource "aws_kms_key" {
    defaults = { arn = "arn:aws:kms:eu-west-1:111122223333:key/00000000-0000-0000-0000-000000000000" }
  }
  mock_resource "aws_iam_openid_connect_provider" {
    defaults = { arn = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::evidence" }
  }
  mock_resource "aws_ecr_repository" {
    defaults = { arn = "arn:aws:ecr:eu-west-1:111122223333:repository/bank" }
  }
}

variables {
  account_id        = "111122223333"
  github_repository = "example/bank"
}

run "only_an_approved_release_can_assume_the_role" {
  assert {
    condition = (
      jsondecode(aws_iam_role.release.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"]
      == "repo:example/bank:environment:production"
    )
    error_message = "The role must trust exactly one repository and environment."
  }
}

run "release_cannot_delete_evidence" {
  assert {
    condition     = !strcontains(aws_iam_role_policy.release.policy, "Delete")
    error_message = "The release role must not delete anything."
  }

  assert {
    condition     = aws_s3_bucket_object_lock_configuration.evidence.rule[0].default_retention[0].days >= 365
    error_message = "Evidence must be kept for a year."
  }
}

run "wildcard_repository_is_refused" {
  command = plan

  variables {
    github_repository = "example/*"
  }

  expect_failures = [var.github_repository]
}
