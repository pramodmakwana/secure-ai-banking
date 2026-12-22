#!/usr/bin/env bash
# Start a throwaway copy of the app and attack it with ZAP.
#   scripts/dast.sh IMAGE REPORT_FOLDER
# Set ZAP_SH to use an installed ZAP instead of the container.
set -euo pipefail
image="${1:?image}"
reports="$(realpath -m "${2:?report folder}")"
cd "$(dirname "$0")/.."
zap_image="ghcr.io/zaproxy/zaproxy:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"
port=18080

secret="$(openssl rand -hex 32)"
password="$(openssl rand -hex 12)"
app="$(docker run --detach --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --publish "127.0.0.1:$port:8080" --env BANK_DEMO_DATA=true \
  --env BANK_JWT_SECRET="$secret" --env BANK_DEMO_PASSWORD="$password" "$image")"
work="$(mktemp -d)"
trap 'docker stop "$app" > /dev/null; rm -rf "$work"' EXIT

export BANK_URL="http://127.0.0.1:$port"
curl --silent --fail --retry 20 --retry-delay 1 --retry-all-errors "$BANK_URL/healthz" > /dev/null
token="$(curl --silent --fail "$BANK_URL/login" --json \
  "{\"username\": \"aoife\", \"password\": \"$password\"}" | jq --raw-output .access_token)"
export ZAP_AUTH_HEADER_VALUE="Bearer $token" REPORT_DIR="$work"

if [[ -n "${ZAP_SH:-}" ]]; then
  "$ZAP_SH" -cmd -dir "$work/home" -autorun "$PWD/dast/zap.yaml"
else
  chmod 777 "$work"
  docker run --rm --network host --volume "$PWD/dast:/plan:ro" --volume "$work:/out" \
    --env BANK_URL --env ZAP_AUTH_HEADER_VALUE --env REPORT_DIR=/out \
    "$zap_image" zap.sh -cmd -autorun /plan/zap.yaml
fi
# A clean report means nothing if every request was turned away at the door.
docker logs "$app" > "$work/app.log" 2>&1
if ! grep --quiet '"GET /accounts HTTP/1.1" 200' "$work/app.log"; then
  echo "ZAP never got past sign-in" >&2
  exit 1
fi
mkdir -p "$reports"
cp "$work/zap.json" "$reports/zap.json"
