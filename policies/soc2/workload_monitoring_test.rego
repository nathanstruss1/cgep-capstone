package compliance.soc2.workload_monitoring_test

import rego.v1

import data.compliance.soc2.workload_monitoring
import data.lib.fixture

test_compliant_plan_passes if {
	count(workload_monitoring.deny) == 0 with input as fixture.plan
}

test_unbounded_function_is_blocked if {
	some finding in workload_monitoring.deny with input as fixture.changed({"aws_lambda_function.f": [{"reserved_concurrent_executions": -1}, {}]})
	finding.gap == "GAP-06"
}

test_short_log_retention_is_blocked if {
	count(workload_monitoring.deny) > 0 with input as fixture.changed({"aws_cloudwatch_log_group.g": [{"retention_in_days": 7}, {}]})
}
