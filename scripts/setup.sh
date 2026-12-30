#!/usr/bin/env bash
# One-time setup after pushing your fork. Creates remote state and the two
# GitHub roles, then stores their names as repository variables.
# Terraform shows its plan and asks before it creates anything.
#
#   AWS_PROFILE=my-sandbox scripts/setup.sh OWNER/REPO [REGION]
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $# -lt 1 ]]; then
  echo "usage: AWS_PROFILE=my-sandbox $0 OWNER/REPO [REGION]" >&2
  exit 2
fi
repo="$1"
region="${2:-us-east-1}"
export AWS_REGION="$region"

for tool in aws gh jq terraform; do
  command -v "$tool" > /dev/null || { echo "Install $tool first" >&2; exit 1; }
done

# Terraform cannot always read SSO profiles, so pass it plain credentials.
if [[ -n "${AWS_PROFILE:-}" ]]; then
  creds="$(aws configure export-credentials --profile "$AWS_PROFILE" --format env)"
  eval "$creds"
  unset AWS_PROFILE
fi

echo "AWS account:"
aws sts get-caller-identity --output table

info="$(gh api "repos/$repo")"
created="$(jq -r .created_at <<< "$info")"
immutable=false
[[ "$created" > "2026-07-15T23:59:59Z" ]] && immutable=true

has_provider="$(aws iam list-open-id-connect-providers --output json |
  jq 'any(.OpenIDConnectProviderList[].Arn; endswith("/token.actions.githubusercontent.com"))')"
# A provider made by an earlier run of this script stays managed here.
managed="$(terraform -chdir=bootstrap state list 2> /dev/null || true)"
if [[ "$managed" == *aws_iam_openid_connect_provider* ]]; then
  has_provider=false
fi

cat > bootstrap/terraform.tfvars << EOF
aws_region           = "$region"
github_owner         = "$(jq -r .owner.login <<< "$info")"
github_repo          = "$(jq -r .name <<< "$info")"
github_owner_id      = "$(jq -r .owner.id <<< "$info")"
github_repo_id       = "$(jq -r .id <<< "$info")"
immutable_subject    = $immutable
create_oidc_provider = $([[ "$has_provider" == true ]] && echo false || echo true)
EOF

# Record provider hashes for the runner and for common laptops.
for dir in bootstrap terraform; do
  terraform -chdir="$dir" providers lock -platform=linux_amd64 -platform=darwin_arm64 -platform=darwin_amd64
done

terraform -chdir=bootstrap init -input=false
terraform -chdir=bootstrap apply

out() { terraform -chdir=bootstrap output -raw "$1"; }
gh variable set AWS_REGION --repo "$repo" --body "$region"
gh variable set AWS_PLAN_ROLE_ARN --repo "$repo" --body "$(out plan_role_arn)"
gh variable set AWS_APPLY_ROLE_ARN --repo "$repo" --body "$(out apply_role_arn)"
gh variable set TF_STATE_BUCKET --repo "$repo" --body "$(out state_bucket)"
gh variable set TF_STATE_KMS_KEY_ARN --repo "$repo" --body "$(out state_kms_key_arn)"

cat > terraform/backend.hcl << EOF
bucket       = "$(out state_bucket)"
key          = "intake/terraform.tfstate"
region       = "$region"
encrypt      = true
kms_key_id   = "$(out state_kms_key_arn)"
use_lockfile = true
EOF

sed -i.bak "s/@GITHUB_OWNER/@$(jq -r .owner.login <<< "$info")/" .github/CODEOWNERS
rm -f .github/CODEOWNERS.bak

limit="$(aws lambda get-account-settings --query AccountLimit.UnreservedConcurrentExecutions --output text)"
echo
echo "Unreserved Lambda concurrency in this account: $limit"
if [[ "$limit" -lt 110 ]]; then
  echo "This may be too low to reserve 10 for the intake function. If Apply fails on"
  echo "concurrency, request a quota increase: Service Quotas > Lambda > Concurrent executions."
fi
echo "Setup complete."
