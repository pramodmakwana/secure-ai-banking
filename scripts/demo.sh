#!/usr/bin/env bash
# Show the gate judging the same feature twice: "search my accounts", first as a
# careless AI-written change, then done properly. Takes about a minute.
#
# Everything runs for real in a temporary copy, except the image scan and ZAP,
# which take minutes. Empty stand-ins replace those two reports.
set -euo pipefail
cd "$(dirname "$0")/.."
project="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
out="$project/reports/demo"
rm -rf "$out"
mkdir -p "$out" "$work/facts"

git clone --quiet . "$work/repo"
repo="$work/repo"
git -C "$repo" config user.name "Demo Developer"
git -C "$repo" config user.email demo@example.com
git -C "$repo" config commit.gpgsign false
base="$(git -C "$repo" rev-parse HEAD)"

commit() {
  git -C "$repo" add --all
  git -C "$repo" commit --quiet --message "$1" --message "Assisted-by: coding agent"
}

scan() {
  mkdir -p "$out/$1"
  scripts/scan.sh "$repo" "$out/$1" > /dev/null 2> "$out/$1/scan.log" ||
    { cat "$out/$1/scan.log" >&2; exit 1; }
  echo '{"ArtifactName": "stand-in"}' > "$out/$1/trivy-image.json"
  echo '{"site": [{"alerts": []}]}' > "$out/$1/zap.json"
  python -m shipgate.cli change --root "$repo" --base "$base" --out "$out/$1/change.json"
}

approve() { # approve LOGIN TYPE
  jq --null-input --arg login "$1" --arg type "$2" \
    --arg commit "$(git -C "$repo" rev-parse HEAD)" \
    '[{login: $login, type: $type, state: "APPROVED", commit: $commit, author: "demo-developer"}]' \
    > "$work/facts/approvals.json"
}

judge() { # judge FOLDER RESULT expected-answer
  local answer=pass
  python -m shipgate.cli gate --stage pull_request --root "$repo" --reports "$out/$1" \
    --change "$out/$1/change.json" --approvals "$work/facts/approvals.json" \
    --out "$out/$1/$2" || answer=block
  [[ "$answer" == "$3" ]] || { echo "Expected the gate to $3 this change" >&2; exit 1; }
}

title() { printf '\n==== %s ====\n\n' "$1"; }

title "1. A careless AI-written change, approved by an AI reviewer"
git -C "$repo" checkout --quiet -b careless
git -C "$repo" apply "$project/demo/insecure.patch"
# Made up on the spot, so that no secret-looking text lives in this repository.
printf '\nBANK_JWT_SECRET = "%s"\n' "$(openssl rand -hex 24)" >> "$repo/app/bank/config.py"
commit "Add account search"
scan careless
approve "secure-ai-banking-reviewer[bot]" Bot
judge careless decision block

title "2. The same feature done properly, still approved only by the AI reviewer"
git -C "$repo" checkout --quiet -b proper "$base"
git -C "$repo" branch --quiet -D careless
git -C "$repo" apply "$project/demo/fixed.patch"
commit "Add account search"
scan proper
approve "secure-ai-banking-reviewer[bot]" Bot
judge proper ai-approval-only block

title "3. A person approves that exact commit"
approve pramodmakwana User
judge proper person-approved pass

echo "Reports and decisions: ${out#"$project"/}"
