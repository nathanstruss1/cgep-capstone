#!/usr/bin/env bash
# Independently check one evidence bundle: signature, hashes, retention.
# Usage: verify_evidence.sh BUCKET PREFIX OWNER/REPO [--link]
#   --link also records the bundle in oscal/evidence.json
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $# -lt 3 ]]; then
  echo "usage: $0 BUCKET PREFIX OWNER/REPO [--link]" >&2
  exit 2
fi
# macOS ships shasum instead of sha256sum.
if command -v sha256sum > /dev/null; then sha=(sha256sum); else sha=(shasum -a 256); fi

bucket="$1" prefix="$2" repo="$3" link="${4:-}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

version="$(aws s3api get-object --bucket "$bucket" --key "$prefix/evidence.tar.gz" \
  "$work/evidence.tar.gz" --query VersionId --output text)"
aws s3api get-object --bucket "$bucket" --key "$prefix/evidence.sigstore.json" \
  "$work/evidence.sigstore.json" > /dev/null

echo "1. Signature: produced by this repository's gate, on main"
cosign verify-blob \
  --bundle "$work/evidence.sigstore.json" \
  --certificate-identity "https://github.com/$repo/.github/workflows/grc-gate.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$work/evidence.tar.gz"

echo "2. SHA-256: every file matches the signed manifest"
mkdir "$work/bundle"
tar -xzf "$work/evidence.tar.gz" -C "$work/bundle"
(cd "$work/bundle" && "${sha[@]}" --check manifest.sha256 > /dev/null && echo "Manifest OK")
digest="$("${sha[@]}" "$work/evidence.tar.gz" | cut -d' ' -f1)"
echo "Bundle $digest"

echo "3. Object Lock: still under retention"
retention="$(aws s3api get-object-retention --bucket "$bucket" --key "$prefix/evidence.tar.gz" \
  --version-id "$version" --query Retention --output json)"
echo "$retention"
until="$(jq -r .RetainUntilDate <<< "$retention")"
python3 - "$until" << 'EOF'
import datetime
import sys

until = datetime.datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00"))
if until <= datetime.datetime.now(datetime.timezone.utc):
    sys.exit("Retention has expired")
EOF

echo "CHAIN INTACT"

if [[ "$link" == "--link" ]]; then
  jq -n --arg uri "s3://$bucket/$prefix/evidence.tar.gz" --arg version "$version" \
    --arg sha "$digest" --arg until "$until" \
    --arg run "$(jq -r .run "$work/bundle/run.json")" \
    --arg commit "$(jq -r .commit "$work/bundle/run.json")" \
    --arg at "$(jq -r .collected_at "$work/bundle/run.json")" \
    '[{uri: $uri, version_id: $version, sha256: $sha, retain_until: $until, run: $run,
       commit: $commit, collected_at: $at}]' > oscal/evidence.json
  python3 scripts/build_oscal.py
  echo "Linked. Commit the oscal/ folder."
fi
