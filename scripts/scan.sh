#!/usr/bin/env bash
# Run every scan that doesn't need the app running, and write one report each.
#   scripts/scan.sh SOURCE REPORT_FOLDER
# In CI this script comes from the protected branch and SOURCE is the change, so
# a change can't switch its own scans off. For the same reason the scanners
# ignore "please skip this line" comments; security/exceptions.yaml is the only
# way to accept a finding.
set -euo pipefail
source="$(realpath "${1:?source folder}")"
mkdir -p "${2:?report folder}"
reports="$(realpath "$2")"
cd "$(dirname "$0")/.."

code=("$source/app/bank" "$source/shipgate" "$source/agents" "$source/scripts")

echo "SAST: bandit"
bandit --quiet --recursive "${code[@]}" --exclude "*/tests/*" --ignore-nosec --exit-zero \
  --format json --output "$reports/bandit.json"

echo "SAST: semgrep"
semgrep scan --quiet --metrics off --disable-version-check --disable-nosem \
  --config security/semgrep/bank.yaml --json --output "$reports/semgrep.json" "${code[@]}"

echo "SCA: pip-audit"
for name in app dev; do
  file="$source/requirements-dev.txt"
  [[ "$name" == app ]] && file="$source/app/requirements.txt"
  # Exit code 1 means "found something", which is for the gate to judge.
  pip-audit --progress-spinner off --disable-pip --require-hashes --requirement "$file" \
    --format json --output "$reports/pip-audit-$name.json" || [[ $? -eq 1 ]]
done

echo "Secrets: gitleaks, whole history"
gitleaks git "$source" --no-banner --log-level error --redact --ignore-gitleaks-allow \
  --config security/gitleaks.toml --exit-code 0 --report-format json \
  --report-path "$reports/gitleaks.json"

echo "IaC: trivy"
trivy config "$source" --quiet --format json --output "$reports/trivy-config.json" \
  --skip-dirs "**/.venv" --skip-dirs "**/.terraform"

echo "Policy: workflows, Kubernetes, Terraform"
mkdir -p "$source/reports-work"
trap 'rm -rf "$source/reports-work"' EXIT
"$source/scripts/render.sh" > "$source/reports-work/kubernetes.yaml"
"$source/scripts/terraform-plan.sh" "$source/reports-work/terraform.json"
python -m shipgate.cli policies --root "$source" --out "$reports/policies.json" \
  --kubernetes "$source/reports-work/kubernetes.yaml" \
  --terraform "$source/reports-work/terraform.json"

echo "AI context: files that assistants read"
python -m shipgate.cli context --root "$source" --out "$reports/context.json"
