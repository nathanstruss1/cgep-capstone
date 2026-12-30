# Write-up: governing the Acme Health intake API

## Primary framework

**The primary framework is SOC 2 Trust Services Criteria (2017).** HIPAA is the obvious choice for patient data, and Acme must comply with it either way. CMMC matters only if the federal pilot goes ahead. SOC 2 fits this project best for three reasons:

- **It answers the business need.** An enterprise customer is asking for a Type II report now.
- **It fits the evidence model.** Type II asks whether controls worked over a period, not whether they existed on one day. A pipeline that leaves signed evidence at every release produces that record as a by-product.
- **It covers availability.** Criterion A1.2 gives versioning and recovery a natural home.

SOC 2 is also the framework I know best, because most of my work involves enterprise requirements. That helped me judge what each criterion is really asking for, not just which setting satisfies it. I also chose it because moving from manual controls to automated ones is critical to where I want to take my GRC career, and this project let me practice that on a framework I already use.

The cost is that SOC 2 criteria are broad. CC6.1 does not say "use a customer-managed key", so I had to argue for each interpretation, and an auditor could ask for more. AICPA also publishes no OSCAL catalog. I wrote a small one covering the eight criteria in scope, in plain summaries, with NIST SP 800-53 cross-references. The OSCAL component cites that catalog.

## The system

Acme Health is a 50-person telehealth company. Patients send intake forms to one API endpoint. A Lambda function writes each form to DynamoDB and any attachment to S3. The system works, but an auditor would struggle with it: the company does not control the encryption keys, the function can delete the records it is meant to collect, and nothing records who read them.

I treated this as an inherited production system. The application code is unchanged. Where AWS lets a control sit beside a resource, it lives in its own `baseline_*.tf` file. Where AWS requires the setting inside the resource, as with a Lambda function's VPC settings, I edited the starter's block and tagged it with its gap number.

## Control coverage

| Gap | SOC 2 | Closed in Terraform | Enforced in policy |
|---|---|---|---|
| GAP-01 S3 encryption | CC6.1 | Yes | `s3_encryption` |
| GAP-02 DynamoDB encryption | CC6.1 | Yes | `dynamodb_encryption` |
| GAP-03 TLS only | CC6.7 | Yes | `s3_tls_only` |
| GAP-04 Versioning | A1.2 | Yes | `data_recovery` |
| GAP-05 VPC | CC6.6 | Yes | `network_boundary` |
| GAP-06 Concurrency, failure queue, tracing | CC7.2 | Yes | `workload_monitoring` |
| GAP-07 Broad role | CC6.3 | Yes | `least_privilege` |
| GAP-08 Logging, throttling, WAF | CC7.2 | Logging and throttling only | `api_monitoring` |

**Why both.** Terraform fixes a gap once. A policy stops it from returning when someone edits the code six months later. None of these gaps was hard enough to fix that policy alone made sense. The one part I could not fix, the firewall, is not enforced either, because a rule that always fails would only teach people to ignore the gate.

Two more policies protect the system around the workload: `audit_evidence` (the trail and vault must exist) and `plan_integrity` (the gate must be able to read the plan).

[COMPLIANCE.md](COMPLIANCE.md) has the full mapping, including before and after.

## Design decisions

### Region and account

Everything runs in `us-east-1`, the starter's default. Nothing in the scenario requires data to stay in a particular place.

The evidence vault shares an account with the workload. A separate account would be stronger, because someone who took over the workload account could not reach the evidence. For a 30-day project I accepted one account, with a separate key and an explicit deny on the pipeline roles. In production I would move the vault out.

### Apply on merge, with no second approval

A merge to `main` deploys without another person clicking a button. The CTO asked for no slowdown, and the gate has already checked the exact plan being applied. A second planning step would open a window in which the thing deployed is not the thing approved, so the pipeline applies the saved plan file.

The trade-off is that a bad change the policies do not recognise will deploy. With real patients I would add a manual approval for changes to encryption, roles or the network.

### Two keys, not one

Patient data uses one KMS key. Logs, the trail and evidence use another. With a single key, anyone allowed to decrypt audit logs could also decrypt patient records. The second key costs about a dollar a month.

The failure queue uses the data key, because a failed event contains the full submission.

### No route to the internet

Putting a function in a VPC usually means paying for a NAT gateway so it can reach AWS services. This function only talks to S3 and DynamoDB, and both offer free gateway endpoints. So there is no NAT gateway and no internet route from the private subnets. If the function were compromised, it would have nowhere to send data except those two services, and the endpoint policies limit it to this table and this bucket.

The trade-off is that any new dependency, such as an email service, will fail until someone adds a path for it. For a system holding patient data, I think that is the right default.

### Object Lock in governance mode

The evidence vault is write-once for 90 days. Object Lock has two modes. In compliance mode nobody can shorten the lock, including the account's root user. In governance mode someone with a specific permission can.

I used governance mode with 90 days because this is a sandbox that has to be torn down. The pipeline's own roles are denied the bypass permission, so the system that writes evidence cannot remove it.

That would not be enough for a real audit. SOC 2 Type II periods usually run from 90 days to a year, and evidence from the first day must last until testing is finished. In production I would use compliance mode, which nobody can override, for about 18 months. I would lock the CloudTrail logs the same way, which this build does not do.

The goal is to meet two needs that pull against each other: nobody can delete evidence to influence an audit, and regulated data can still be deleted when it should be. Keeping them separate makes both possible. Evidence bundles hold configuration and test results, not patient records. Patient data would follow its own retention schedule covering old versions, backups and legal holds, with a locked record that each deletion took place.

### Two pipeline roles

GitHub logs in to AWS with short-lived tokens, so no access keys are stored. Pull requests get a role that can read settings but change nothing. Only code already merged to `main` can use the role that deploys.

AWS's `ReadOnlyAccess` policy reads data as well as settings. Left alone, any pull request could have read patient records. Both roles therefore carry an explicit deny on reading the table, the uploads and the failure queue.

GitHub changed its token format in July 2026 to include numeric repository ids. The trust policy matches the full new format exactly, with no wildcards, so a recreated repository with the same name cannot assume the role.

## Making the gate fail closed

The hardest part was not writing the policies. It was making sure that a policy with nothing to look at does not pass.

**Unknown values.** Before the first deployment Terraform does not know any ARNs, so it marks everything built from them as "known after apply". The starter's role policy is built that way. A simple rule that searches for `dynamodb:*` finds nothing and passes, even though the wildcard is there. My rule treats an unreadable policy as a failure. Policies must be written as `aws_iam_policy_document` blocks, which stay readable.

**Matching settings to buckets.** For the same reason, bucket names are unknown on a first plan. The policies read the references in the plan's configuration section instead, so "this encryption setting belongs to that bucket" holds both before and after deployment.

**Missing resources.** GAP-01 is the absence of a resource. Each rule starts from the thing that must be protected and asks whether protection exists. Adding a new bucket without encryption fails without any change to the policies.

**Empty or partial plans.** `plan_integrity` fails if the input is empty, if the workload is missing, or if resources are hidden in modules the other policies do not walk.

To prove this, `tests/gap_regression.py` puts each gap back into a copy of the Terraform and runs the real gate against a mock of AWS. It covers 14 variations across all eight gaps, including subtle ones such as a TLS rule narrowed to one action. It runs on every pull request.

## How the pipeline produces evidence

One run, end to end:

1. A pull request opens. Static checks run, then Plan and Policy Check, using a read-only role.
2. If a policy finds anything, the run fails and the merge is blocked.
3. After the merge, Plan and Policy Check run again on `main`. Apply uses that same plan.
4. Sign bundles the results and signs them. Upload stores them in the vault and confirms the lock.

The run to verify is [52771247315](https://github.com/nathanstruss1/cgep-capstone/actions/runs/52771247315), the first deployment to `main`. Its evidence is stored under `runs/2026/12/30/52771247315-1`, and the OSCAL component links to it.

Each release produces a bundle containing the plan, policy results, unit test results, the policies themselves, the OSCAL files and details of the run. Three independent checks protect it:

1. **Signature.** Cosign signs with the workflow's identity, not a stored key. The signature shows that this repository's gate, running on `main`, made the bundle.
2. **Hashes.** A manifest covers every file, so a change to any one is detectable.
3. **Retention.** Object Lock shows the bundle has not been replaced since.

Because the policies are in the bundle with the plan, an auditor can re-run the check and compare results without trusting our pipeline.

One limit: keyless signing records the repository name and workflow in a public transparency log. That is fine for a public capstone, but a private company should decide it deliberately.

## Trade-offs and what I would do with another sprint

I would authenticate the API first, because anyone with the URL can submit a form today. That is the most direct risk to patients. I would test a restore second, because it is quick to do and an untested backup is hard to defend in a SOC 2 audit. The firewall comes third because it changes the architecture, followed by a permissions boundary that limits what the pipeline's roles can do.

The main thing I learned is how different automated evidence feels from manual evidence. In my enterprise work, evidence is often gathered after the fact. Here each release produced its own signed evidence, and I could verify the signature, hashes and retention lock with one command. That changed how I think about audit readiness: it can be a by-product of releasing, not a separate project.

## What I did not get to

These are real gaps, not wording.

| Gap | Why it is open | What I would do |
|---|---|---|
| **No web application firewall (part of GAP-08)** | AWS WAF cannot attach to an HTTP API. | Put CloudFront with WAF in front, or move to a REST API. Both change the workload's architecture, so I would agree it with the product team first. |
| **The API has no authentication** | Out of scope in the brief. Anyone with the URL can submit a form. Throttling limits the damage but is not access control. | Add a JWT authorizer. This is the first thing I would fix. |
| **The failure queue rarely fires** | It closes the letter of GAP-06, but Lambda only uses it for asynchronous calls and API Gateway calls synchronously. A failed form returns an error and raises an alarm instead. | Accept submissions into a queue first, then process them. |
| **The deploy role can edit workload roles** | It has to create them, so a malicious merge could grant one of them extra permissions. The gate reads those permissions, and the role cannot edit itself. | Add a permissions boundary and require review of changes to `policies/` and the workflows. |
| **Restores are not tested** | Backups exist, but nobody has restored one. | Schedule a quarterly restore and store the result as evidence. |
| **No on-call process** | Alarms send email. Nothing shows that anyone responds. | Define response times and keep incident records. A Type II auditor will ask. |
| **No threat detection or cross-region copy** | GuardDuty and replication are account-level or cost decisions. | Enable GuardDuty. Replicate the vault first, then patient data. |
| **No deletion process for patient data** | Out of scope in the brief. Old file versions persist for a year. | Agree a retention schedule, then automate it. |

GAP-08 is therefore partly closed, and the OSCAL marks CC7.2 as partial. A1.2 is partial too, because a backup that has never been restored is only a promise.

SOC 2 also covers matters no code can satisfy, such as risk assessment, vendor management, training and access reviews. This repository supports an attestation. It does not amount to one.
