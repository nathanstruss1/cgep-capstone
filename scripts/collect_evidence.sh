#!/usr/bin/env bash
# Bundle what an auditor needs to re-perform the gate for this run.
set -euo pipefail
cd "$(dirname "$0")/.."

bundle="$(mktemp -d)"
trap 'rm -rf "$bundle"' EXIT

cp plan.json evidence/policy-results.json "$bundle/"
cp -R policies oscal "$bundle/"
opa test policies --format json > "$bundle/policy-unit-tests.json"
terraform -chdir=terraform output -json > "$bundle/terraform-outputs.json"

jq -n \
  --arg framework "SOC 2 Trust Services Criteria (2017)" \
  --arg repository "$GITHUB_REPOSITORY" \
  --arg commit "$GITHUB_SHA" \
  --arg run "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID" \
  --arg attempt "$GITHUB_RUN_ATTEMPT" \
  --arg actor "$GITHUB_ACTOR" \
  --arg collected "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg terraform "$(terraform version -json | jq -r .terraform_version)" \
  --arg opa "$(opa version | awk '/^Version/ {print $2}')" \
  '{framework: $framework, repository: $repository, commit: $commit, run: $run,
    attempt: $attempt, actor: $actor, collected_at: $collected,
    tools: {terraform: $terraform, opa: $opa}}' > "$bundle/run.json"

# Hash every file, so a change to any one of them is detectable.
(cd "$bundle" && find . -type f ! -name manifest.sha256 -print0 | sort -z | xargs -0 sha256sum > manifest.sha256)

tar --sort=name --owner=0 --group=0 --numeric-owner -czf evidence/evidence.tar.gz -C "$bundle" .
sha256sum evidence/evidence.tar.gz
