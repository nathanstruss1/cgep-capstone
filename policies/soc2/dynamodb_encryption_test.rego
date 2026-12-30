package compliance.soc2.dynamodb_encryption_test

import rego.v1

import data.compliance.soc2.dynamodb_encryption
import data.lib.fixture

test_compliant_plan_passes if {
	count(dynamodb_encryption.deny) == 0 with input as fixture.plan
}

test_default_key_is_blocked if {
	some finding in dynamodb_encryption.deny with input as fixture.changed({"aws_dynamodb_table.t": [{}, {}]})
	finding.gap == "GAP-02"
}

test_rotation_off_is_blocked if {
	count(dynamodb_encryption.deny) > 0 with input as fixture.changed({"aws_kms_key.k": [{"enable_key_rotation": false}, {}]})
}
