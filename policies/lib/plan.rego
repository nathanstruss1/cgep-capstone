# METADATA
# title: Helpers for reading Terraform plan JSON
# description: >
#   On a first plan most ARNs are unknown, so values alone cannot show which
#   bucket an encryption setting belongs to. These helpers also read the
#   plan's configuration section, which records the references between
#   resources whether or not anything has been deployed.
package lib.plan

import rego.v1

# Resources with their planned values.
planned(type) := [r |
	some r in input.planned_values.root_module.resources
	r.mode == "managed"
	r.type == type
]

# Resource blocks as written, with their references.
configured(type) := [r |
	some r in input.configuration.root_module.resources
	r.mode == "managed"
	r.type == type
]

policy_document(address) := doc if {
	some doc in input.configuration.root_module.resources
	doc.mode == "data"
	doc.type == "aws_iam_policy_document"
	doc.address == address
}

# True when an expression refers to the resource at this address.
refers_to(expr, address) if address in expr.references

# Every address of a given type that an expression refers to.
referenced(expr, type) := {ref |
	some ref in expr.references
	parts := split(ref, ".")
	count(parts) == 2
	parts[0] == type
}

referenced_documents(expr) := {ref |
	some ref in expr.references
	startswith(ref, "data.aws_iam_policy_document.")
	count(split(ref, ".")) == 3
}

# Resources of a type whose bucket argument points at this bucket.
attached_to_bucket(type, bucket_address) := [r |
	some r in configured(type)
	refers_to(r.expressions.bucket, bucket_address)
]

# Planned values for a configured block. Includes count and for_each copies.
values_of(address) := [r.values |
	some r in input.planned_values.root_module.resources
	base_address(r.address) == address
]

base_address(address) := split(address, "[")[0]

# AWS policy JSON allows a single string where a list is expected.
as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

finding(control, gap, resource, text) := {
	"msg": sprintf("[SOC 2 %s] %s: %s", [control, resource, text]),
	"control": control,
	"gap": gap,
	"resource": resource,
}
