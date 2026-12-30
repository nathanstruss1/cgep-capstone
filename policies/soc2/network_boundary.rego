# METADATA
# title: Compute that touches PHI sits inside the VPC boundary
# custom:
#   framework: soc2
#   controls: ["CC6.6"]
#   gaps: ["GAP-05"]
#   severity: high
#   remediation: "Add a vpc_config with private subnets and a security group, remove 0.0.0.0/0 rules, and block public bucket access."
package compliance.soc2.network_boundary

import rego.v1

import data.lib.plan

anywhere := {"0.0.0.0/0", "::/0"}

deny contains plan.finding("CC6.6", "GAP-05", fn.address, "not attached to VPC subnets with a security group") if {
	some fn in plan.configured("aws_lambda_function")
	not inside_vpc(fn)
}

deny contains plan.finding("CC6.6", "none", sg.address, "security group is open to the internet") if {
	some sg in plan.planned("aws_security_group")
	some direction in ["ingress", "egress"]
	some rule in sg.values[direction]
	some field in ["cidr_blocks", "ipv6_cidr_blocks"]
	some cidr in rule[field]
	cidr in anywhere
}

deny contains plan.finding("CC6.6", "none", rule.address, "security group rule is open to the internet") if {
	some type in ["aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"]
	some rule in plan.planned(type)
	some field in ["cidr_ipv4", "cidr_ipv6"]
	rule.values[field] in anywhere
}

deny contains plan.finding("CC6.6", "none", rule.address, "security group rule is open to the internet") if {
	some rule in plan.planned("aws_security_group_rule")
	some field in ["cidr_blocks", "ipv6_cidr_blocks"]
	some cidr in rule.values[field]
	cidr in anywhere
}

deny contains plan.finding("CC6.6", "none", bucket.address, "public access is not fully blocked") if {
	some bucket in plan.configured("aws_s3_bucket")
	not public_access_blocked(bucket.address)
}

inside_vpc(fn) if {
	some vpc in fn.expressions.vpc_config
	count(plan.referenced(vpc.subnet_ids, "aws_subnet")) > 0
	count(plan.referenced(vpc.security_group_ids, "aws_security_group")) > 0
}

public_access_blocked(address) if {
	some block in plan.attached_to_bucket("aws_s3_bucket_public_access_block", address)
	some values in plan.values_of(block.address)
	values.block_public_acls == true
	values.block_public_policy == true
	values.ignore_public_acls == true
	values.restrict_public_buckets == true
}
