#!/usr/bin/env bash
# Require a pull request and a passing gate before anything reaches main.
# Usage: protect_main.sh OWNER/REPO
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "usage: $0 OWNER/REPO" >&2
  exit 2
fi

# No approvals are required, because a solo owner cannot approve their own work.
gh api --method PUT "repos/$1/branches/main/protection" --input - > /dev/null << 'EOF'
{
  "required_status_checks": {"strict": true, "contexts": ["Static checks", "GRC gate"]},
  "enforce_admins": true,
  "required_pull_request_reviews": {"required_approving_review_count": 0},
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
EOF
echo "main is protected."
