# METADATA
# title: The intake function is bounded, traced and keeps failed events
# custom:
#   framework: soc2
#   controls: ["CC7.2"]
#   gaps: ["GAP-06"]
#   severity: medium
#   remediation: "Set reserved_concurrent_executions, dead_letter_config and tracing_config mode Active. Keep logs for 365 days or more."
package compliance.soc2.workload_monitoring

import rego.v1

import data.lib.plan

minimum_log_days := 365

deny contains plan.finding("CC7.2", "GAP-06", fn.address, "no reserved concurrency") if {
	some fn in plan.planned("aws_lambda_function")
	not reserved(fn)
}

deny contains plan.finding("CC7.2", "GAP-06", fn.address, "no dead-letter queue") if {
	some fn in plan.configured("aws_lambda_function")
	not has_dlq(fn)
}

deny contains plan.finding("CC7.2", "GAP-06", fn.address, "X-Ray active tracing is off") if {
	some fn in plan.planned("aws_lambda_function")
	not traced(fn)
}

# Zero means "keep forever" in CloudWatch, which satisfies the minimum.
deny contains plan.finding("CC7.2", "none", group.address, sprintf("logs are kept for less than %d days", [minimum_log_days])) if {
	some group in plan.planned("aws_cloudwatch_log_group")
	days := object.get(group.values, "retention_in_days", 0)
	days != 0
	days < minimum_log_days
}

reserved(fn) if fn.values.reserved_concurrent_executions > 0

has_dlq(fn) if {
	some dlq in fn.expressions.dead_letter_config
	count(dlq.target_arn.references) > 0
}

traced(fn) if fn.values.tracing_config[_].mode == "Active"
