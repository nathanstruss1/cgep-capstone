#!/usr/bin/env bash
# Put the signed bundle in the vault and confirm that Object Lock took hold.
# Usage: upload_evidence.sh BUCKET
set -euo pipefail
cd "$(dirname "$0")/.."

bucket="$1"
prefix="runs/$(date -u +%Y/%m/%d)/${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"

for file in evidence.tar.gz evidence.sigstore.json; do
  version="$(aws s3api put-object --bucket "$bucket" --key "$prefix/$file" \
    --body "evidence/$file" --checksum-algorithm SHA256 --query VersionId --output text)"
  # Fails the run if the object is not locked.
  aws s3api get-object-retention --bucket "$bucket" --key "$prefix/$file" \
    --version-id "$version" --output json
done

echo "Evidence prefix: $prefix"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo
    echo "**Evidence stored.** Verify it with:"
    echo
    echo "    scripts/verify_evidence.sh BUCKET $prefix $GITHUB_REPOSITORY"
  } >> "$GITHUB_STEP_SUMMARY"
fi
