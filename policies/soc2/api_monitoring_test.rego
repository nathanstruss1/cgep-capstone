package compliance.soc2.api_monitoring_test

import rego.v1

import data.compliance.soc2.api_monitoring
import data.lib.fixture

test_compliant_plan_passes if {
	count(api_monitoring.deny) == 0 with input as fixture.plan
}

test_no_access_log_is_blocked if {
	some finding in api_monitoring.deny with input as fixture.changed({"aws_apigatewayv2_stage.s": [{"default_route_settings": [{"throttling_rate_limit": 20, "throttling_burst_limit": 40}]}, {}]})
	finding.gap == "GAP-08"
}

test_no_throttling_is_blocked if {
	some finding in api_monitoring.deny with input as fixture.changed({"aws_apigatewayv2_stage.s": [{}, {"access_log_settings": [{"destination_arn": fixture.ref("aws_cloudwatch_log_group.g")}]}]})
	finding.gap == "GAP-08"
}
