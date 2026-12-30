package compliance.soc2.network_boundary_test

import rego.v1

import data.compliance.soc2.network_boundary
import data.lib.fixture

test_compliant_plan_passes if {
	count(network_boundary.deny) == 0 with input as fixture.plan
}

test_outside_vpc_is_blocked if {
	some finding in network_boundary.deny with input as fixture.changed({"aws_lambda_function.f": [{}, {}]})
	finding.gap == "GAP-05"
}

test_open_egress_is_blocked if {
	count(network_boundary.deny) > 0 with input as fixture.changed({"aws_vpc_security_group_egress_rule.e": [{"cidr_ipv4": "0.0.0.0/0"}, {}]})
}

test_open_inline_ingress_is_blocked if {
	count(network_boundary.deny) > 0 with input as fixture.changed({"aws_security_group.g": [{"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]}, {}]})
}

test_public_access_not_blocked_is_blocked if {
	count(network_boundary.deny) > 0 with input as fixture.without("aws_s3_bucket_public_access_block.b")
}
