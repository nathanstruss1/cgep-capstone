# Acme Health patient intake: SOC 2 capstone (CGE-P)

This is a governed fork of [cgep-app-starter](https://github.com/GRCEngClub/cgep-app-starter), a patient intake API that ships with eight deliberate compliance gaps. This repository closes seven of them in code, closes most of the eighth, and stops all eight from coming back.

**Primary framework:** SOC 2 Trust Services Criteria (2017), Security and Availability.

> **Status:** graded and passed on 30 December 2026. The live AWS environment was shut down the same day, and the pipeline is turned off. The evidence links in `oscal/` point to storage that no longer exists; I keep private copies of the signed bundles. The code still deploys to a new account with the steps below, and the checks that need no AWS account still run.

| Read this | For |
|---|---|
| [COMPLIANCE.md](COMPLIANCE.md) | Each SOC 2 criterion, the code that meets it, and before/after for every gap |
| [WRITEUP.md](WRITEUP.md) | Design decisions, trade-offs and open gaps |
| [GAPS.md](GAPS.md), [WORKLOAD.md](WORKLOAD.md), [FRAMEWORKS.md](FRAMEWORKS.md) | The original brief |

## How it works

```
pull request ──> Static checks ──> Plan ──> Policy Check ──> merge allowed
merge to main ─> Static checks ──> Plan ──> Policy Check ──> Apply ──> Sign ──> Upload
                                                 │                              │
                                       any finding stops here        write-once evidence vault
```

| Layer | Where |
|---|---|
| Terraform baseline: KMS keys, evidence vault, CloudTrail, network boundary, alarms | `terraform/baseline_*.tf` |
| Policy suite: 10 Rego policies with unit tests | `policies/soc2/` |
| Pipeline and daily drift check | `.github/workflows/` |
| OSCAL catalog, profile and component | `oscal/` |
| Remote state and GitHub's AWS roles, no stored keys | `bootstrap/` |

## Check it without an AWS account

You need Terraform 1.10+, OPA, Conftest, TFLint and Python 3.12.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r tests/requirements.txt

make lint            # format, validate, tflint
make test-policies   # policy unit tests
make oscal-check     # control chain, then OSCAL validation
make test-gaps       # puts each starter gap back and proves the gate blocks it
```

`make test-gaps` runs Terraform against a local mock of AWS. It is the quickest way to see the gate fail closed.

## Deploy it

You need a sandbox AWS account, plus the AWS CLI, GitHub CLI and `jq`.

```bash
# 1. Create remote state and the GitHub roles. Shows a plan and asks first.
AWS_PROFILE=my-sandbox scripts/setup.sh nathanstruss1/cgep-capstone

# 2. Commit on a branch and open a pull request against your own fork.
gh repo set-default nathanstruss1/cgep-capstone
git switch -c capstone && git add -A && git commit -m "Add SOC 2 controls"
git push -u origin capstone
gh pr create --base main --fill

# 3. Merge when the gate is green. The merge deploys.
make test AWS_PROFILE=my-sandbox
```

After the first pull request has run, `scripts/protect_main.sh nathanstruss1/cgep-capstone` makes a passing gate a requirement for merging.

Optional repository settings: secret `ALERT_EMAIL` (receives alarms) and variable `LAMBDA_RESERVED_CONCURRENCY` (default 10).

## Verify the evidence

Each merge prints an evidence prefix in the run summary. This checks the signature, recomputes every hash and confirms the retention lock. It ends with `CHAIN INTACT`:

```bash
scripts/verify_evidence.sh BUCKET PREFIX nathanstruss1/cgep-capstone
```

Add `--link` to record that bundle in the OSCAL component.

## Tear down

`make destroy` removes the workload and also deletes the locked evidence, so keep it running until grading is finished. Lambda network interfaces can take a while to release.

## License

[MIT](LICENSE), as stated in the original starter.
