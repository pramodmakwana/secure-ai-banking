#!/usr/bin/env bash
# List each reviewer's latest verdict on a pull request, for the release gate.
#   scripts/approvals.sh NUMBER > approvals.json
set -euo pipefail
number="${1:?pull request number}"
repository="${GITHUB_REPOSITORY:?owner/name}"

author="$(gh api "repos/$repository/pulls/$number" --jq .user.login)"
gh api --paginate "repos/$repository/pulls/$number/reviews?per_page=100" |
  jq --slurp --arg author "$author" '
    add // []
    | map(select(.state != "COMMENTED" and .state != "PENDING" and .user != null))
    | group_by(.user.login)
    | map(max_by(.submitted_at)
        | {login: .user.login, type: .user.type, state, commit: .commit_id, author: $author})'
