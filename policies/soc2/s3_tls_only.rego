# METADATA
# title: S3 buckets refuse unencrypted connections
# description: >
#   The bucket policy must deny every S3 action to every principal when
#   aws:SecureTransport is false. A policy written with jsonencode() is
#   unreadable until the bucket exists, so it fails until it can be read.
# custom:
#   framework: soc2
#   controls: ["CC6.7"]
#   gaps: ["GAP-03"]
#   severity: high
#   remediation: "Attach a bucket policy, written as aws_iam_policy_document, that denies s3:* to everyone when aws:SecureTransport is false."
package compliance.soc2.s3_tls_only

import rego.v1

import data.lib.plan

deny contains plan.finding("CC6.7", "GAP-03", bucket.address, "no bucket policy that denies requests made without TLS") if {
	some bucket in plan.configured("aws_s3_bucket")
	not denies_plaintext(bucket.address)
}

denies_plaintext(address) if {
	some policy in plan.attached_to_bucket("aws_s3_bucket_policy", address)
	some ref in plan.referenced_documents(policy.expressions.policy)
	doc := plan.policy_document(ref)
	some statement in doc.expressions.statement
	statement.effect.constant_value == "Deny"
	"s3:*" in statement.actions.constant_value
	plan.refers_to(statement.resources, address)
	some principal in statement.principals
	"*" in principal.identifiers.constant_value
	some condition in statement.condition
	condition.test.constant_value == "Bool"
	condition.variable.constant_value == "aws:SecureTransport"
	condition.values.constant_value == ["false"]

	# Any further condition would narrow the deny.
	count(statement.condition) == 1
}
