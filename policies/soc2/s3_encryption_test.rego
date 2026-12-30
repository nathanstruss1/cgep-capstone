package compliance.soc2.s3_encryption_test

import rego.v1

import data.compliance.soc2.s3_encryption
import data.lib.fixture

test_compliant_plan_passes if {
	count(s3_encryption.deny) == 0 with input as fixture.plan
}

test_no_encryption_block_is_blocked if {
	some finding in s3_encryption.deny with input as fixture.without("aws_s3_bucket_server_side_encryption_configuration.b")
	finding.gap == "GAP-01"
}

test_aws_managed_key_is_blocked if {
	some finding in s3_encryption.deny with input as fixture.changed({"aws_s3_bucket_server_side_encryption_configuration.b": [
		{"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}]}]},
		{"bucket": fixture.ref("aws_s3_bucket.b"), "rule": [{"apply_server_side_encryption_by_default": [{}]}]},
	]})
	finding.gap == "GAP-01"
}

test_second_bucket_not_covered_is_blocked if {
	some finding in s3_encryption.deny with input as fixture.changed({"aws_s3_bucket.other": [{}, {}]})
	finding.gap == "GAP-01"
}
