#!/usr/bin/env bash
# Validate both OSCAL files in a throwaway trestle workspace.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cd "$work"
trestle init --local > /dev/null
mkdir -p catalogs/soc2 component-definitions/acme-health-intake
cp "$root/oscal/catalog.json" catalogs/soc2/catalog.json
cp "$root/oscal/component-definition.json" component-definitions/acme-health-intake/component-definition.json
trestle validate --all
