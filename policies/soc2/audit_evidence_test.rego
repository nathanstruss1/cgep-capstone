package compliance.soc2.audit_evidence_test

import rego.v1

import data.compliance.soc2.audit_evidence
import data.lib.fixture

test_compliant_plan_passes if {
	count(audit_evidence.deny) == 0 with input as fixture.plan
}

test_no_trail_is_blocked if {
	count(audit_evidence.deny) > 0 with input as fixture.without("aws_cloudtrail.t")
}

test_trail_switched_off_is_blocked if {
	count(audit_evidence.deny) > 0 with input as fixture.changed({"aws_cloudtrail.t": [object.union(fixture.resources["aws_cloudtrail.t"][0], {"enable_logging": false}), fixture.resources["aws_cloudtrail.t"][1]]})
}

test_lock_too_short_is_blocked if {
	count(audit_evidence.deny) > 0 with input as fixture.changed({"aws_s3_bucket_object_lock_configuration.b": [{"rule": [{"default_retention": [{"mode": "GOVERNANCE", "days": 1}]}]}, {"bucket": fixture.ref("aws_s3_bucket.b")}]})
}
