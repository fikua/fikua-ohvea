#!/usr/bin/env bash
# Fails when a package imports across the module boundaries of the monorepo:
#   - a service imports only its own packages, pkg/... and internal/...
#   - pkg/... never imports a service
# Go's internal/ rule already stops most cross-service imports; this also
# covers packages outside a service's internal/ folder.
set -euo pipefail

mod=$(go list -m)
fail=0
while read -r pkg imports; do
  rel=${pkg#"$mod"/}
  for imp in $imports; do
    [[ $imp == "$mod"/* ]] || continue
    dep=${imp#"$mod"/}
    case $rel in
      services/*)
        svc=$(cut -d/ -f1-2 <<<"$rel")
        case $dep in
          "$svc"|"$svc"/*|pkg/*|internal/*) ;;
          *) echo "$rel imports $dep (another service)"; fail=1 ;;
        esac ;;
      pkg/*)
        case $dep in
          services/*) echo "$rel imports $dep (pkg must not import a service)"; fail=1 ;;
        esac ;;
    esac
  done
done < <(go list -f '{{.ImportPath}} {{join .Imports " "}} {{join .TestImports " "}}' ./...)

exit $fail
