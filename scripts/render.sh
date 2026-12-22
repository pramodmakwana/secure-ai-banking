#!/usr/bin/env bash
# Render the Kubernetes manifests, optionally for one released image.
#   scripts/render.sh                       placeholder digest, for policy checks
#   scripts/render.sh ghcr.io/o/r@sha256:…  the release to deploy
set -euo pipefail
cd "$(dirname "$0")/.."

image="${1:-}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp deploy/kubernetes/*.yaml "$work/"

if [[ -n "$image" ]]; then
  if [[ ! "$image" =~ ^[a-z0-9./_:-]+@sha256:[0-9a-f]{64}$ ]]; then
    echo "Name the image by digest, not by tag: $image" >&2
    exit 2
  fi
  sed -i -e "s|newName: .*|newName: ${image%@*}|" -e "s|digest: .*|digest: ${image#*@}|" \
    "$work/kustomization.yaml"
fi
kubectl kustomize "$work"
