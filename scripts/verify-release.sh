#!/usr/bin/env bash
# Prove where a released image came from before anything deploys it, and write
# the answers for the release gate. A failed check becomes `false`, so the gate
# can list every problem at once.
#   scripts/verify-release.sh ghcr.io/owner/name@sha256:… v1.2.3 OUTPUT.json
set -uo pipefail
image="${1:?image by digest}"
tag="${2:?release tag}"
out="${3:?output file}"
repository="${GITHUB_REPOSITORY:?owner/name}"
workflow="$repository/.github/workflows/build-and-sign.yml"

check() {
  local name="$1"
  shift
  if "$@" > /dev/null; then
    echo "$name: verified" >&2
    echo true
  else
    echo "$name: NOT VERIFIED" >&2
    echo false
  fi
}

attested() {
  gh attestation verify "oci://$image" --repo "$repository" --signer-workflow "$workflow" \
    --source-ref "refs/tags/$tag" --predicate-type "$1"
}

signature="$(check signature cosign verify "$image" \
  --certificate-identity "https://github.com/$workflow@refs/tags/$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com)"
provenance="$(check provenance attested https://slsa.dev/provenance/v1)"
sbom="$(check sbom attested https://cyclonedx.org/bom)"

jq --null-input --arg image "$image" --arg tag "$tag" --argjson signature "$signature" \
  --argjson provenance "$provenance" --argjson sbom "$sbom" \
  '{image: $image, tag: $tag, signature: $signature, provenance: $provenance, sbom: $sbom}' > "$out"
