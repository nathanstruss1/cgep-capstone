package compliance.soc2.plan_integrity_test

import rego.v1

import data.compliance.soc2.plan_integrity
import data.lib.fixture

test_compliant_plan_passes if {
	count(plan_integrity.deny) == 0 with input as fixture.plan
}

test_empty_input_is_blocked if {
	count(plan_integrity.deny) > 0 with input as {}
}

test_modules_refused_is_blocked if {
	count(plan_integrity.deny) > 0 with input as object.union(fixture.plan, {"configuration": {"root_module": {"module_calls": {"hidden": {}}}}})
}

test_workload_missing_is_blocked if {
	count(plan_integrity.deny) > 0 with input as fixture.without("aws_lambda_function.f")
}
