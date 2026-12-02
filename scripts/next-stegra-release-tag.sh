#!/usr/bin/env bash
set -euo pipefail

# Read Cisco tags from a separate namespace: the fork also has unsuffixed tags.
base=$(git for-each-ref --merged=HEAD --sort=-version:refname \
  --format='%(refname:strip=2)' refs/upstream-release-tags |
  awk '/^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/ && !found { print; found=1 }')
base=${base:-v0.1.0}
# Version sort is numeric (.10 > .9); skip unrelated and malformed suffixes.
tags=$(git tag --list "$base-stegra.*" --sort=-version:refname)
for tag in $tags; do
  suffix=${tag#"$base-stegra."}
  if [[ $suffix =~ ^[1-9][0-9]*$ ]]; then
    printf '%s-stegra.%s\n' "$base" "$((suffix + 1))"
    exit 0
  fi
done
printf '%s-stegra.1\n' "$base"
