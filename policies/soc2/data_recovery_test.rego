package compliance.soc2.data_recovery_test

import rego.v1

import data.compliance.soc2.data_recovery
import data.lib.fixture

test_compliant_plan_passes if {
	count(data_recovery.deny) == 0 with input as fixture.plan
}

test_versioning_suspended_is_blocked if {
	some finding in data_recovery.deny with input as fixture.changed({"aws_s3_bucket_versioning.b": [{"versioning_configuration": [{"status": "Suspended"}]}, {"bucket": fixture.ref("aws_s3_bucket.b")}]})
	finding.gap == "GAP-04"
}

test_no_point_in_time_recovery_is_blocked if {
	count(data_recovery.deny) > 0 with input as fixture.changed({"aws_dynamodb_table.t": [{}, {}]})
}
