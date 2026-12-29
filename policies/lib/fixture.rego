# METADATA
# title: Smallest plan that passes every policy (unit tests only)
# description: Hand-written, not Terraform output. Tests change one thing at a time.
package lib.fixture

import rego.v1

ref(address) := {"references": [concat("", [address, ".id"]), address]}

const(value) := {"constant_value": value}

tls_document := {
	"address": "data.aws_iam_policy_document.b", "mode": "data", "type": "aws_iam_policy_document",
	"expressions": {"statement": [{
		"effect": const("Deny"),
		"actions": const(["s3:*"]),
		"resources": ref("aws_s3_bucket.b"),
		"principals": [{"type": const("*"), "identifiers": const(["*"])}],
		"condition": [{"test": const("Bool"), "variable": const("aws:SecureTransport"), "values": const(["false"])}],
	}]},
}

role_document := {
	"address": "data.aws_iam_policy_document.r", "mode": "data", "type": "aws_iam_policy_document",
	"expressions": {"statement": [{"actions": const(["dynamodb:PutItem"]), "resources": ref("aws_dynamodb_table.t")}]},
}

# address -> [planned values, configured expressions]
resources := {
	"aws_kms_key.k": [{"enable_key_rotation": true}, {}],
	"aws_s3_bucket.b": [{"object_lock_enabled": true}, {}],
	"aws_s3_bucket_server_side_encryption_configuration.b": [
		{"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}]}]},
		{"bucket": ref("aws_s3_bucket.b"), "rule": [{"apply_server_side_encryption_by_default": [{"kms_master_key_id": ref("aws_kms_key.k")}]}]},
	],
	"aws_s3_bucket_versioning.b": [{"versioning_configuration": [{"status": "Enabled"}]}, {"bucket": ref("aws_s3_bucket.b")}],
	"aws_s3_bucket_public_access_block.b": [
		{"block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true},
		{"bucket": ref("aws_s3_bucket.b")},
	],
	"aws_s3_bucket_policy.b": [{}, {"bucket": ref("aws_s3_bucket.b"), "policy": {"references": ["data.aws_iam_policy_document.b.json", "data.aws_iam_policy_document.b"]}}],
	"aws_s3_bucket_object_lock_configuration.b": [
		{"rule": [{"default_retention": [{"mode": "GOVERNANCE", "days": 90}]}]},
		{"bucket": ref("aws_s3_bucket.b")},
	],
	"aws_dynamodb_table.t": [
		{"server_side_encryption": [{"enabled": true}], "point_in_time_recovery": [{"enabled": true}]},
		{"server_side_encryption": [{"kms_key_arn": ref("aws_kms_key.k")}]},
	],
	"aws_iam_role_policy.r": [{}, {"policy": {"references": ["data.aws_iam_policy_document.r.json", "data.aws_iam_policy_document.r"]}}],
	"aws_lambda_function.f": [
		{"reserved_concurrent_executions": 10, "tracing_config": [{"mode": "Active"}]},
		{
			"vpc_config": [{"subnet_ids": {"references": ["aws_subnet.private"]}, "security_group_ids": ref("aws_security_group.f")}],
			"dead_letter_config": [{"target_arn": ref("aws_sqs_queue.q")}],
		},
	],
	"aws_apigatewayv2_stage.s": [
		{"default_route_settings": [{"throttling_rate_limit": 20, "throttling_burst_limit": 40}]},
		{"access_log_settings": [{"destination_arn": ref("aws_cloudwatch_log_group.g")}]},
	],
	"aws_cloudwatch_log_group.g": [{"retention_in_days": 365}, {}],
	"aws_cloudtrail.t": [
		{"is_multi_region_trail": true, "enable_log_file_validation": true, "include_global_service_events": true},
		{"kms_key_id": ref("aws_kms_key.k")},
	],
}

plan := render(resources, [tls_document, role_document])

# The passing plan with some resources replaced or added.
changed(overrides) := render(object.union(resources, overrides), [tls_document, role_document])

without(address) := render(object.remove(resources, [address]), [tls_document, role_document])

with_documents(documents) := render(resources, documents)

render(items, documents) := {
	"planned_values": {"root_module": {"resources": [r |
		some address, pair in items
		r := {"address": address, "mode": "managed", "type": split(address, ".")[0], "values": pair[0]}
	]}},
	"configuration": {"root_module": {"resources": array.concat(
		[r |
			some address, pair in items
			r := {"address": address, "mode": "managed", "type": split(address, ".")[0], "expressions": pair[1]}
		],
		documents,
	)}},
}
