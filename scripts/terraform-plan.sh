#!/usr/bin/env bash
# Write a Terraform plan as JSON for the policy check. Needs no AWS account:
# everything in the plan is new, so Terraform never has to ask AWS anything.
#   scripts/terraform-plan.sh OUTPUT.json
set -euo pipefail
out="$(realpath -m "${1:?output file}")"
cd "$(dirname "$0")/.."

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp deploy/terraform/*.tf deploy/terraform/.terraform.lock.hcl "$work/"
cat > "$work/offline_override.tf" <<'EOF'
provider "aws" {
  access_key                  = "offline"
  secret_key                  = "offline"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}
EOF

export CHECKPOINT_DISABLE=1
terraform -chdir="$work" init -backend=false -input=false > /dev/null
terraform -chdir="$work" plan -input=false -lock=false -out=plan.bin \
  -var account_id=111122223333 -var github_repository=pramodmakwana/secure-ai-banking > /dev/null
mkdir -p "$(dirname "$out")"
terraform -chdir="$work" show -json plan.bin > "$out"
