# METADATA
# title: DynamoDB tables are encrypted with a customer-managed key
# description: Covers the submissions table, and the rotation setting of every key that protects data.
# custom:
#   framework: soc2
#   controls: ["CC6.1"]
#   gaps: ["GAP-02"]
#   severity: high
#   remediation: "Add a server_side_encryption block whose kms_key_arn references an aws_kms_key with enable_key_rotation = true."
package compliance.soc2.dynamodb_encryption

import rego.v1

import data.lib.plan

deny contains plan.finding("CC6.1", "GAP-02", table.address, "not encrypted with a customer-managed KMS key") if {
	some table in plan.configured("aws_dynamodb_table")
	not encrypted_with_cmk(table)
}

deny contains plan.finding("CC6.1", "none", key.address, "automatic key rotation is off") if {
	some key in plan.planned("aws_kms_key")
	not key.values.enable_key_rotation == true
}

encrypted_with_cmk(table) if {
	some sse in table.expressions.server_side_encryption
	count(plan.referenced(sse.kms_key_arn, "aws_kms_key")) > 0
	some values in plan.values_of(table.address)
	values.server_side_encryption[_].enabled == true
}
