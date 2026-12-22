#!/usr/bin/env bash
# Install pinned tools after checking each download against scripts/tools.lock.
# A scanner is a third party with access to your code, so it gets the same care
# as any dependency: in March 2026 attackers moved the tags of a popular scanner's
# GitHub Action to a version that stole credentials. A checksum stops that.
#   scripts/install-tools.sh FOLDER [tool ...]     default: every tool
set -euo pipefail
target="$(realpath -m "${1:?folder to install into}")"
shift
lock="$(cd "$(dirname "$0")" && pwd)/tools.lock"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$target" "$work/download"

while read -r name version sha url; do
  [[ -z "$name" || "$name" == \#* ]] && continue
  [[ $# -gt 0 && " $* " != *" $name "* ]] && continue
  file="$work/download/${url##*/}"
  curl --fail --silent --show-error --location --retry 3 --output "$file" "$url"
  echo "$sha  $file" | sha256sum --check --quiet
  case "$file" in
    *.tar.gz) tar -xzf "$file" -C "$work" "$name" ;;
    *.zip) unzip -q -o "$file" "$name" -d "$work" ;;
    *) mv "$file" "$work/$name" ;;
  esac
  install -m 0755 "$work/$name" "$target/$name"
  echo "$name $version"
done < "$lock"
