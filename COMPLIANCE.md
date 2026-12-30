# Control mapping: SOC 2 to code

Primary framework: SOC 2 Trust Services Criteria (2017). The same mapping is machine-readable in [`oscal/components/acme-health-intake.json`](oscal/components/acme-health-intake.json). `scripts/check_traceability.py` fails the build if a policy, the OSCAL and the catalog stop agreeing.

The NIST SP 800-53 column is a cross-reference, not a second claim.

## Criteria

| SOC 2 | What we do | Terraform | Policy | Status | 800-53 |
|---|---|---|---|---|---|
| CC6.1 Logical access | Customer-managed, rotating keys for all patient data; a separate key for logs and evidence | `baseline_kms.tf`, `baseline_uploads.tf`, `main.tf` | `s3_encryption`, `dynamodb_encryption` | Implemented | SC-12, SC-28 |
| CC6.3 Least privilege | The intake role can write submissions and nothing else | `main.tf` | `least_privilege` | Implemented | AC-6 |
| CC6.6 Boundaries | Private subnets, no internet route, egress to S3 and DynamoDB only | `baseline_network.tf`, `main.tf` | `network_boundary` | Implemented | SC-7 |
| CC6.7 Data in transit | Buckets refuse requests made without TLS | `baseline_*.tf` | `s3_tls_only` | Implemented | SC-8 |
| CC7.1 Change detection | Daily comparison of live settings with code | `.github/workflows/drift.yml` | whole suite, re-run | Implemented | CM-6, SI-7 |
| CC7.2 Monitoring | CloudTrail with data events, access and flow logs, tracing, alarms, throttling | `baseline_cloudtrail.tf`, `baseline_monitoring.tf`, `main.tf` | `workload_monitoring`, `api_monitoring`, `audit_evidence` | Partial: no WAF, no on-call process | AU-2, AU-9, SI-4 |
| CC8.1 Change management | Plan, check, apply the same plan, sign, store | `.github/workflows/grc-gate.yml` | `plan_integrity` | Implemented | CM-3 |
| A1.2 Recovery | Versioned attachments, 35-day point-in-time recovery | `baseline_uploads.tf`, `main.tf` | `data_recovery` | Partial: restores not tested, one region | CP-9 |

## The eight gaps, before and after

| Gap | SOC 2 | Before | After | Blocked by |
|---|---|---|---|---|
| GAP-01 | CC6.1 | Uploads used AWS's default S3 encryption | SSE-KMS with the data key | `s3_encryption` |
| GAP-02 | CC6.1 | Table used an AWS-owned key | Table encrypted with the data key | `dynamodb_encryption` |
| GAP-03 | CC6.7 | No rule against unencrypted requests | Bucket policy denies them | `s3_tls_only` |
| GAP-04 | A1.2 | Overwritten files were lost | Versioning on, old versions kept a year | `data_recovery` |
| GAP-05 | CC6.6 | Function ran outside the VPC | Private subnets, restricted security group | `network_boundary` |
| GAP-06 | CC7.2 | No concurrency limit, failure queue or tracing | All three set, with alarms | `workload_monitoring` |
| GAP-07 | CC6.3 | `dynamodb:*` and `s3:*` | `PutItem` on one table, `PutObject` on one prefix | `least_privilege` |
| GAP-08 | CC7.2 | No access log, throttling or WAF | Access log and throttling. **WAF still open** | `api_monitoring` |

## How to re-perform the tests

| Question | Command |
|---|---|
| Does the gate catch each gap? | `make test-gaps` |
| Does each policy behave as described? | `make test-policies` |
| Does every control trace to code? | `make oscal-check` |
| Is a stored evidence bundle genuine? | `scripts/verify_evidence.sh BUCKET PREFIX nathanstruss1/cgep-capstone` |
