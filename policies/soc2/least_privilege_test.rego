package compliance.soc2.least_privilege_test

import rego.v1

import data.compliance.soc2.least_privilege
import data.lib.fixture

test_compliant_plan_passes if {
	count(least_privilege.deny) == 0 with input as fixture.plan
}

test_unreadable_policy_is_blocked if {
	some finding in least_privilege.deny with input as fixture.changed({"aws_iam_role_policy.r": [{}, {"policy": {"references": ["aws_dynamodb_table.t.arn", "aws_dynamodb_table.t"]}}]})
	finding.gap == "GAP-07"
}

test_wildcard_as_written_is_blocked if {
	some finding in least_privilege.deny with input as fixture.with_documents([fixture.tls_document, json.patch(fixture.role_document, [{"op": "replace", "path": "/expressions/statement/0/actions", "value": fixture.const(["dynamodb:*"])}])])
	finding.gap == "GAP-07"
}

test_wildcard_as_rendered_is_blocked if {
	some finding in least_privilege.deny with input as fixture.changed({"aws_iam_role_policy.r": [{"policy": json.marshal({"Statement": {"Effect": "Allow", "Action": "s3:*"}})}, {"policy": {}}]})
	finding.gap == "GAP-07"
}

test_every_resource_is_blocked if {
	some finding in least_privilege.deny with input as fixture.with_documents([fixture.tls_document, json.patch(fixture.role_document, [{"op": "replace", "path": "/expressions/statement/0/resources", "value": fixture.const(["*"])}])])
	finding.gap == "GAP-07"
}

test_broad_managed_policy_is_blocked if {
	some finding in least_privilege.deny with input as fixture.changed({"aws_iam_role_policy_attachment.a": [{"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"}, {}]})
	finding.gap == "GAP-07"
}
