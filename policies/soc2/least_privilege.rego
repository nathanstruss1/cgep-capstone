# METADATA
# title: Roles hold only the permissions they use
# description: >
#   The starter builds its role policy with jsonencode() around ARNs that do
#   not exist yet, so on a first plan Terraform reports the whole policy as
#   unknown and dynamodb:* is invisible. An unreadable policy is therefore a
#   failure, not a pass. Policies written as aws_iam_policy_document stay
#   readable. Once values are known, the rendered JSON is checked as well.
# custom:
#   framework: soc2
#   controls: ["CC6.3"]
#   gaps: ["GAP-07"]
#   severity: critical
#   remediation: "List the exact actions and ARNs the workload uses in an aws_iam_policy_document. Remove wildcards."
package compliance.soc2.least_privilege

import rego.v1

import data.lib.plan

policy_types := ["aws_iam_role_policy", "aws_iam_policy"]

# Calls that AWS only supports with Resource "*".
no_resource_scope := {"xray:PutTraceSegments", "xray:PutTelemetryRecords"}

deny contains plan.finding("CC6.3", "GAP-07", policy.address, "permissions cannot be read from the plan; use aws_iam_policy_document") if {
	some type in policy_types
	some policy in plan.configured(type)
	not readable(policy)
}

# As written.
deny contains plan.finding("CC6.3", "GAP-07", address, sprintf("allows wildcard action %s", [action])) if {
	some address, statements in allow_statements
	some statement in statements
	some action in statement.actions.constant_value
	wildcard(action)
}

deny contains plan.finding("CC6.3", "GAP-07", address, "an Allow statement has actions that are computed or use not_actions") if {
	some address, statements in allow_statements
	some statement in statements
	not statement.actions.constant_value
}

deny contains plan.finding("CC6.3", "GAP-07", address, sprintf("allows %s on every resource", [action])) if {
	some address, statements in allow_statements
	some statement in statements
	"*" in statement.resources.constant_value
	some action in statement.actions.constant_value
	not action in no_resource_scope
}

# As rendered, once values are known.
deny contains plan.finding("CC6.3", "GAP-07", policy.address, sprintf("allows wildcard action %s", [action])) if {
	some type in policy_types
	some policy in plan.planned(type)
	some statement in plan.as_list(json.unmarshal(policy.values.policy).Statement)
	statement.Effect == "Allow"
	some action in plan.as_list(statement.Action)
	wildcard(action)
}

deny contains plan.finding("CC6.3", "GAP-07", attachment.address, "attaches a broad AWS managed policy") if {
	some attachment in plan.planned("aws_iam_role_policy_attachment")
	regex.match(`(AdministratorAccess|PowerUserAccess|FullAccess)$`, attachment.values.policy_arn)
}

readable(policy) if {
	docs := plan.referenced_documents(policy.expressions.policy)
	count(docs) > 0
	every ref in docs {
		plan.policy_document(ref).expressions.statement
	}
}

readable(policy) if {
	some values in plan.values_of(policy.address)
	is_string(values.policy)
}

allow_statements[policy.address] contains statement if {
	some type in policy_types
	some policy in plan.configured(type)
	some ref in plan.referenced_documents(policy.expressions.policy)
	some statement in plan.policy_document(ref).expressions.statement
	not denies(statement)
}

denies(statement) if statement.effect.constant_value == "Deny"

wildcard(action) if action == "*"

wildcard(action) if endswith(action, ":*")
