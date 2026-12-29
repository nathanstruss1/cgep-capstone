# Write-up: governing the Acme Health intake API

## 1. The situation

Acme Health is a 50-person telehealth company. Patients send intake forms to one API endpoint. A Lambda function writes each form to DynamoDB and any attachment to S3. The system works, but an auditor would struggle with it: the company does not control the encryption keys, the function can delete the records it is meant to collect, and nothing records who read them.

I treated this as an inherited production system. The application code is unchanged. Where AWS lets a control sit beside a resource, it lives in its own `baseline_*.tf` file. Where AWS requires the setting inside the resource, as with a Lambda function's VPC settings, I edited the starter's block and tagged it with its gap number.

## 2. Why SOC 2

HIPAA is the obvious choice for patient data, and Acme must comply with it either way. I chose SOC 2 as the primary framework for three reasons:

- **It answers the business need.** The brief says Acme wants a Type II attestation for enterprise customers.
- **It fits the evidence model.** Type II asks whether controls worked over a period, not whether they existed on one day. A pipeline that leaves signed evidence at every release produces that record as a by-product.
- **It covers availability.** Criterion A1.2 gives versioning and recovery a natural home.

> **YOUR CALL:** replace this note with one or two sentences on why SOC 2 matters to you or your work.

The cost is that SOC 2 criteria are broad. CC6.1 does not say "use a customer-managed key". I had to argue for each interpretation, and an auditor could ask for more. AICPA also publishes no OSCAL catalog, so I wrote a small one covering the eight criteria in scope, in my own words, with NIST SP 800-53 cross-references.

## 3. Design decisions

### Two keys, not one

Patient data uses one KMS key. Logs, the trail and evidence use another. With a single key, anyone allowed to decrypt audit logs could also decrypt patient records. The second key costs about a dollar a month.

The failure queue uses the data key, because a failed event contains the full submission.

### No route to the internet

Putting a function in a VPC usually means paying for a NAT gateway so it can reach AWS services. This function only talks to S3 and DynamoDB, and both offer free gateway endpoints. So there is no NAT gateway and no internet route from the private subnets. If the function were compromised, it would have nowhere to send data except those two services, and the endpoint policies limit it to this table and this bucket.

The trade-off is that any new dependency, such as an email service, will fail until someone adds a path for it. For a system holding patient data, I think that is the right default.

### Object Lock in governance mode

The evidence vault is write-once for 90 days. Object Lock has two modes. In compliance mode nobody can shorten the lock, including the account's root user. In governance mode someone with a specific permission can.

I used governance mode because this is a sandbox that has to be torn down. The pipeline's own roles are explicitly denied the bypass permission, so the system that writes evidence cannot remove it. In production I would switch to compliance mode with at least a year of retention, to cover a full Type II period. Both are variables.

> **YOUR CALL:** confirm you agree with this choice, or change the variables, then delete this note.

### Two pipeline roles

GitHub logs in to AWS with short-lived tokens, so no access keys are stored. Pull requests get a role that can read settings but change nothing. Only code already merged to `main` can use the role that deploys.

AWS's `ReadOnlyAccess` policy reads data as well as settings. Left alone, any pull request could have read patient records. Both roles therefore carry an explicit deny on reading the table, the uploads and the failure queue.

GitHub changed its token format in July 2026 to include numeric repository ids. The trust policy matches the full new format exactly, with no wildcards, so a recreated repository with the same name cannot assume the role.

### Apply the plan that was checked

The pipeline checks a saved plan file and then applies that same file. Planning again at apply time would open a window in which the thing deployed is not the thing approved.

## 4. Making the gate fail closed

The hardest part was not writing the policies. It was making sure that a policy with nothing to look at does not pass.

**Unknown values.** Before the first deployment Terraform does not know any ARNs, so it marks everything built from them as "known after apply". The starter's role policy is built that way. A simple rule that searches for `dynamodb:*` finds nothing and passes, even though the wildcard is there. My rule treats an unreadable policy as a failure. Policies must be written as `aws_iam_policy_document` blocks, which stay readable.

**Matching settings to buckets.** For the same reason, bucket names are unknown on a first plan. The policies read the references in the plan's configuration section instead, so "this encryption setting belongs to that bucket" holds both before and after deployment.

**Missing resources.** GAP-01 is the absence of a resource. Each rule starts from the thing that must be protected and asks whether protection exists. Adding a new bucket without encryption fails without any change to the policies.

**Empty or partial plans.** `plan_integrity` fails if the input is empty, if the workload is missing, or if resources are hidden in modules the other policies do not walk.

To prove this, `tests/gap_regression.py` puts each gap back into a copy of the Terraform and runs the real gate against a mock of AWS. It covers 14 variations across all eight gaps, including subtle ones such as a TLS rule narrowed to one action. It runs on every pull request.

## 5. Evidence an auditor can check

Each release produces a bundle containing the plan, policy results, unit test results, the policies themselves, the OSCAL files and details of the run. Three independent checks protect it:

1. **Signature.** Cosign signs with the workflow's identity, not a stored key. The signature shows that this repository's gate, running on `main`, made the bundle.
2. **Hashes.** A manifest covers every file, so a change to any one is detectable.
3. **Retention.** Object Lock shows the bundle has not been replaced since.

Because the policies are in the bundle with the plan, an auditor can re-run the check and compare results without trusting our pipeline.

One limit: keyless signing records the repository name and workflow in a public transparency log. That is fine for a public capstone, but a private company should decide it deliberately.

## 6. What is still open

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

## 7. What I would do next

In order: authenticate the API, put a firewall in front of it, test a restore, and add a permissions boundary. The first two reduce the most risk to patients. The last two turn "partial" into something I could defend to an auditor.

> **YOUR CALL:** change this order if you would prioritise differently, and add one thing you learned during your own deployment. Then delete this note.
