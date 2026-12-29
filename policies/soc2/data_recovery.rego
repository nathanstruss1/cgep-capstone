# METADATA
# title: PHI stores can be restored
# description: Versioning on every bucket and point-in-time recovery on every table.
# custom:
#   framework: soc2
#   controls: ["A1.2"]
#   gaps: ["GAP-04"]
#   severity: high
#   remediation: "Add aws_s3_bucket_versioning with status Enabled, and point_in_time_recovery on tables."
package compliance.soc2.data_recovery

import rego.v1

import data.lib.plan

deny contains plan.finding("A1.2", "GAP-04", bucket.address, "versioning is not enabled, so overwrites cannot be undone") if {
	some bucket in plan.configured("aws_s3_bucket")
	not versioned(bucket.address)
}

deny contains plan.finding("A1.2", "none", table.address, "point-in-time recovery is not enabled") if {
	some table in plan.planned("aws_dynamodb_table")
	not recoverable(table)
}

versioned(address) if {
	some versioning in plan.attached_to_bucket("aws_s3_bucket_versioning", address)
	some values in plan.values_of(versioning.address)
	values.versioning_configuration[_].status == "Enabled"
}

recoverable(table) if table.values.point_in_time_recovery[_].enabled == true
