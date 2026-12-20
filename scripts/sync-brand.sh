#!/usr/bin/env bash
# Copies web/brand/ (header, footer and font of the Ohvea applications) into
# each application. Every one is published on its own, so it keeps a copy.
#   scripts/sync-brand.sh           copy
#   scripts/sync-brand.sh --check   fail when a copy is different (CI)
set -euo pipefail
cd "$(dirname "$0")/.."

targets=(
  web/wallet/src/brand
  web/demo/public/brand
  web/explorer/public/brand
  web/issuer-portal/public/brand
  services/issuer/web/static/brand
  services/relying-party/web/static/brand
)
for dir in "${targets[@]}"; do
  if [[ ${1:-} == --check ]]; then
    diff -r web/brand "$dir" || { echo "run scripts/sync-brand.sh" >&2; exit 1; }
  else
    mkdir -p "$dir" && cp web/brand/* "$dir/"
  fi
done
