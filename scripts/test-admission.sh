#!/usr/bin/env bash
# Prove that the admission policy lets a signed image in and keeps others out.
# Uses the real policy, a throwaway registry and a throwaway signing key in place
# of GitHub's identity, so it needs no cluster and no account.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
registry="$(docker run --detach --rm --publish 127.0.0.1::5000 \
  registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373)"
trap 'docker stop "$registry" > /dev/null; rm -rf "$work"' EXIT
port="$(docker port "$registry" 5000 | cut -d: -f2)"
host="localhost:$port"
export COSIGN_PASSWORD=""

push() { # Push a tiny image and print its name by digest.
  printf 'FROM scratch\nLABEL name=%s\n' "$1" |
    docker build --quiet --provenance=false --tag "$host/$1:test" - > /dev/null
  docker push --quiet "$host/$1:test" > /dev/null
  # An earlier run may have left other names on the same image, so keep only the digest.
  local digest
  digest="$(docker inspect --format '{{index .RepoDigests 0}}' "$host/$1:test")"
  echo "$host/$1@${digest#*@}"
}

key() { cosign generate-key-pair --output-key-prefix "$work/$1" 2> /dev/null; }

sign() { # Without the public transparency log, which a throwaway key has no place in.
  echo '{"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json"}' > "$work/offline.json"
  cosign sign --yes --key "$work/$1.key" --signing-config "$work/offline.json" "$2" \
    2> "$work/sign.log" || { cat "$work/sign.log" >&2; exit 1; }
}

expect() { # expect pass|fail "description" main-image [init-image]
  cat > "$work/pod.yaml" <<EOF
apiVersion: v1
kind: Pod
metadata: {name: test, namespace: bank}
spec:
  containers: [{name: main, image: "$3"}]
  initContainers: [{name: init, image: "${4:-$3}"}]
EOF
  local result=fail
  if kyverno apply "$work/policy.yaml" --resource "$work/pod.yaml" --registry \
    --values-file "$work/values.yaml" > "$work/output" 2>&1 &&
    grep --quiet "pass: 1, fail: 0" "$work/output"; then
    result=pass
  elif ! grep --quiet "pass: 0, fail: 1" "$work/output"; then
    cat "$work/output" >&2
    exit 1 # Neither answer: the policy did not run.
  fi
  echo "$2: $result"
  [[ "$result" == "$1" ]]
}

key release
key stranger
python - "$work" <<'EOF'
import sys
from pathlib import Path

import yaml

work = Path(sys.argv[1])
policy = yaml.safe_load(Path("deploy/admission/require-signed-image.yaml").read_text())
policy["spec"]["attestors"][0]["cosign"] = {
    "key": {"data": (work / "release.pub").read_text()},
    "ctlog": {"insecureIgnoreTlog": True, "insecureIgnoreSCT": True},
}
(work / "policy.yaml").write_text(yaml.safe_dump(policy))
labels = {"kubernetes.io/metadata.name": "bank"}
values = {
    "apiVersion": "cli.kyverno.io/v1alpha1",
    "kind": "Values",
    "metadata": {"name": "values"},
    "namespaceSelector": [{"name": "bank", "labels": labels}],
}
(work / "values.yaml").write_text(yaml.safe_dump(values))
EOF

signed="$(push signed)"
unsigned="$(push unsigned)"
foreign="$(push foreign)"
sign release "$signed"
sign stranger "$foreign"

expect pass "Signed by the release" "$signed"
expect fail "Not signed" "$unsigned"
expect fail "Signed by someone else" "$foreign"
expect fail "Signed, with an unsigned init container" "$signed" "$unsigned"
