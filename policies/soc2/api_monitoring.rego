# METADATA
# title: The public API is logged and throttled
# description: WAF is not checked, because AWS WAF cannot attach to an HTTP API stage. See WRITEUP.md.
# custom:
#   framework: soc2
#   controls: ["CC7.2"]
#   gaps: ["GAP-08"]
#   severity: high
#   remediation: "Add access_log_settings that point to a log group, and default_route_settings with rate and burst limits."
package compliance.soc2.api_monitoring

import rego.v1

import data.lib.plan

deny contains plan.finding("CC7.2", "GAP-08", stage.address, "access logging is off") if {
	some stage in plan.configured("aws_apigatewayv2_stage")
	not logged(stage)
}

deny contains plan.finding("CC7.2", "GAP-08", stage.address, "no request throttling") if {
	some stage in plan.planned("aws_apigatewayv2_stage")
	not throttled(stage)
}

logged(stage) if {
	some settings in stage.expressions.access_log_settings
	count(plan.referenced(settings.destination_arn, "aws_cloudwatch_log_group")) > 0
}

throttled(stage) if {
	some settings in stage.values.default_route_settings
	settings.throttling_rate_limit > 0
	settings.throttling_burst_limit > 0
}
