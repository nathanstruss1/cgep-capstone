# METADATA
# title: S3 buckets are encrypted with a customer-managed key
# description: Default encryption must be SSE-KMS and must reference a KMS key defined in this configuration.
# custom:
#   framework: soc2
#   controls: ["CC6.1"]
#   gaps: ["GAP-01"]
#   severity: high
#   remediation: "Add aws_s3_bucket_server_side_encryption_configuration with sse_algorithm aws:kms and a kms_master_key_id that references an aws_kms_key."
package compliance.soc2.s3_encryption

import rego.v1

import data.lib.plan

deny contains plan.finding("CC6.1", "GAP-01", bucket.address, "no default encryption with a customer-managed KMS key") if {
	some bucket in plan.configured("aws_s3_bucket")
	not encrypted_with_cmk(bucket.address)
}

encrypted_with_cmk(address) if {
	some sse in plan.attached_to_bucket("aws_s3_bucket_server_side_encryption_configuration", address)
	some rule in sse.expressions.rule
	some settings in rule.apply_server_side_encryption_by_default
	count(plan.referenced(settings.kms_master_key_id, "aws_kms_key")) > 0
	some values in plan.values_of(sse.address)
	values.rule[_].apply_server_side_encryption_by_default[_].sse_algorithm == "aws:kms"
}
