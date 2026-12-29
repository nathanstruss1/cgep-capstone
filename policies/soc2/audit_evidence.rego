# METADATA
# title: The audit trail and evidence vault exist and resist tampering
# description: >
#   Checks for a multi-region, validated, encrypted trail and at least one
#   bucket under Object Lock. Removing either one fails the gate.
# custom:
#   framework: soc2
#   controls: ["CC7.2"]
#   gaps: []
#   severity: high
#   remediation: "Restore the multi-region, validated, encrypted trail and the Object Lock retention rule on the evidence bucket."
package compliance.soc2.audit_evidence

import rego.v1

import data.lib.plan

minimum_lock_days := 30

deny contains plan.finding("CC7.2", "none", "aws_cloudtrail", "no multi-region trail with log validation and a customer-managed key") if {
	not sound_trail
}

deny contains plan.finding("CC7.2", "none", "aws_s3_bucket_object_lock_configuration", sprintf("no evidence bucket with at least %d days of Object Lock retention", [minimum_lock_days])) if {
	not locked_vault
}

sound_trail if {
	some trail in plan.configured("aws_cloudtrail")
	count(plan.referenced(trail.expressions.kms_key_id, "aws_kms_key")) > 0
	some values in plan.values_of(trail.address)
	values.is_multi_region_trail == true
	values.enable_log_file_validation == true
	values.include_global_service_events == true
	object.get(values, "enable_logging", true) == true
}

locked_vault if {
	some lock in plan.configured("aws_s3_bucket_object_lock_configuration")
	some values in plan.values_of(lock.address)
	some retention in values.rule[_].default_retention
	retention.mode in {"GOVERNANCE", "COMPLIANCE"}
	retention.days >= minimum_lock_days
	some bucket in plan.planned("aws_s3_bucket")
	plan.refers_to(lock.expressions.bucket, plan.base_address(bucket.address))
	bucket.values.object_lock_enabled == true
}
