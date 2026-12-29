.PHONY: help setup init plan test destroy fmt lint creds test-policies test-gaps oscal oscal-check scan preflight

# Set AWS_PROFILE in your shell before running, or pass on the command line:
#   make plan AWS_PROFILE=my-sandbox
AWS_PROFILE ?= default

# If your profile is AWS SSO-based, the Terraform provider can't always
# read the profile directly. Export credentials into env vars first.
CREDS = eval "$$(aws configure export-credentials --profile $(AWS_PROFILE) --format env)"
TF_BIN ?= terraform

help: ## List the targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "%-15s %s\n", $$1, $$2}'

init: ## Connect to the remote state that scripts/setup.sh created
	@$(CREDS) && $(TF_BIN) -chdir=terraform init -input=false -backend-config=backend.hcl

plan: init ## Show what the pipeline would change
	@$(CREDS) && $(TF_BIN) -chdir=terraform plan

test: init ## Smoke test the deployed API
	@$(CREDS) && API_URL=$$($(TF_BIN) -chdir=terraform output -raw api_url) && \
		echo "POST $$API_URL" && \
		curl -sS -X POST "$$API_URL" \
			-H 'content-type: application/json' \
			-d '{"patient_id":"P-0001","fields":{"reason":"smoke-test"}}' \
		| python3 -m json.tool

destroy: init ## Tear down the workload AND delete the locked evidence. Only after grading.
	@$(CREDS) && $(TF_BIN) -chdir=terraform apply -var sandbox_teardown=true && \
		$(TF_BIN) -chdir=terraform destroy -var sandbox_teardown=true

creds: ## Print the active AWS identity (sanity check)
	@$(CREDS) && aws sts get-caller-identity

fmt: ## Format Terraform and Rego
	$(TF_BIN) fmt -recursive
	opa fmt --write policies

lint: ## Format check, validate and tflint
	$(TF_BIN) fmt -check -recursive
	for dir in terraform bootstrap; do \
		$(TF_BIN) -chdir=$$dir init -backend=false -input=false > /dev/null && \
		$(TF_BIN) -chdir=$$dir validate && \
		tflint --chdir=$$dir --config="$(CURDIR)/.tflint.hcl" || exit 1; \
	done

test-policies: ## Policy format, type check and unit tests
	opa fmt --fail --list policies
	opa check --strict policies
	opa test policies --verbose

test-gaps: ## Put each starter gap back and prove the gate blocks it
	TF_BIN=$(TF_BIN) python3 tests/gap_regression.py

oscal: ## Rebuild the OSCAL files
	python3 scripts/build_oscal.py

oscal-check: ## Check the control chain and validate OSCAL with trestle
	python3 scripts/build_oscal.py --check
	python3 scripts/check_traceability.py
	scripts/validate_oscal.sh

scan: ## Security scanners
	checkov --config-file .checkov.yaml
	gitleaks git --redact --no-banner .

preflight: ## Last check before submitting
	python3 scripts/preflight.py
