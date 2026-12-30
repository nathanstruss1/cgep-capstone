# METADATA
# title: The gate refuses plans it cannot fully read
# description: >
#   A policy that finds nothing to check passes silently. This one fails the
#   run when the input is empty, is not a plan, hides resources inside
#   modules the other policies do not walk, or lacks the inherited workload.
# custom:
#   framework: soc2
#   controls: ["CC8.1"]
#   gaps: []
#   severity: critical
#   remediation: "Run the gate on the output of terraform show -json, and define resources in the root module."
package compliance.soc2.plan_integrity

import rego.v1

import data.lib.plan

deny contains plan.finding("CC8.1", "none", "plan", "input has no planned resources, so nothing can be verified") if {
	not has_resources
}

deny contains plan.finding("CC8.1", "none", "plan", "input has no configuration section; use the output of terraform show -json") if {
	not input.configuration.root_module.resources
}

deny contains plan.finding("CC8.1", "none", name, "module calls are not evaluated by this suite; define resources in the root module") if {
	some name, _ in input.configuration.root_module.module_calls
}

deny contains plan.finding("CC8.1", "none", type, "in-scope resource type is missing from the plan") if {
	has_resources
	some type in {"aws_s3_bucket", "aws_dynamodb_table", "aws_lambda_function", "aws_apigatewayv2_stage"}
	count(plan.planned(type)) == 0
}

has_resources if count(input.planned_values.root_module.resources) > 0
