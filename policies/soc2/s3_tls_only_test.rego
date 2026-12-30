package compliance.soc2.s3_tls_only_test

import rego.v1

import data.compliance.soc2.s3_tls_only
import data.lib.fixture

test_compliant_plan_passes if {
	count(s3_tls_only.deny) == 0 with input as fixture.plan
}

test_no_bucket_policy_is_blocked if {
	some finding in s3_tls_only.deny with input as fixture.without("aws_s3_bucket_policy.b")
	finding.gap == "GAP-03"
}

test_allow_instead_of_deny_is_blocked if {
	some finding in s3_tls_only.deny with input as fixture.with_documents([fixture.role_document, json.patch(fixture.tls_document, [{"op": "replace", "path": "/expressions/statement/0/effect", "value": fixture.const("Allow")}])])
	finding.gap == "GAP-03"
}

test_extra_condition_narrows_deny_is_blocked if {
	some finding in s3_tls_only.deny with input as fixture.with_documents([fixture.role_document, json.patch(fixture.tls_document, [{"op": "add", "path": "/expressions/statement/0/condition/-", "value": {"test": fixture.const("Bool")}}])])
	finding.gap == "GAP-03"
}
