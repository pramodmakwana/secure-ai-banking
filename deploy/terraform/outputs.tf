output "registry_url" {
  value = aws_ecr_repository.bank.repository_url
}

output "evidence_bucket" {
  value = aws_s3_bucket.evidence.bucket
}

output "release_role_arn" {
  value = aws_iam_role.release.arn
}
