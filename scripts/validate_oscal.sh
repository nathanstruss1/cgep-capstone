#!/usr/bin/env bash
# Validate the OSCAL files in a throwaway trestle workspace.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cd "$work"
trestle init --local > /dev/null
mkdir -p catalogs/soc2 profiles/soc2-intake component-definitions/acme-health-intake
cp "$root/oscal/catalogs/soc2-tsc-2017.json" catalogs/soc2/catalog.json
cp "$root/oscal/profiles/soc2-intake.json" profiles/soc2-intake/profile.json
cp "$root/oscal/components/acme-health-intake.json" component-definitions/acme-health-intake/component-definition.json
trestle validate --all
