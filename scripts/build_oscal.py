#!/usr/bin/env python3
"""Build the OSCAL catalog, profile and component definition.

    build_oscal.py          write the files
    build_oscal.py --check  fail if the committed files are out of date

AICPA does not publish the Trust Services Criteria in OSCAL. The catalog here
lists only the criteria in scope, described in our own words, so that every
control id in the component resolves to something.
"""

import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OSCAL = ROOT / "oscal"
VERSION = "1.0.0"
OSCAL_VERSION = "1.1.3"
LAST_MODIFIED = "2026-12-29T00:00:00+00:00"
NS = "https://github.com/GRCEngClub/cgep-app-starter/ns"
CATALOG_URL = "https://raw.githubusercontent.com/nathanstruss1/cgep-capstone/main/oscal/catalogs/soc2-tsc-2017.json"
SEED = uuid.UUID("6f1f3b1e-6d0f-4b7e-9f57-3a1f0c6b2d10")

# id -> (title, summary in our words, related NIST SP 800-53 Rev. 5 controls)
CRITERIA = {
    "cc6.1": ("Logical access protection", "Protect information assets with logical access controls, including encryption and key custody.", ["sc-12", "sc-28"]),
    "cc6.3": ("Least-privilege authorization", "Grant access by role, limited to what each role needs.", ["ac-6"]),
    "cc6.6": ("Boundary protection", "Guard system boundaries against access from outside.", ["sc-7"]),
    "cc6.7": ("Protection in transit", "Restrict and protect information while it moves.", ["sc-8"]),
    "cc7.1": ("Configuration change detection", "Detect configuration changes that introduce weaknesses.", ["cm-6", "si-7"]),
    "cc7.2": ("Monitoring for anomalies", "Watch system components for signs of attack, failure or error.", ["au-2", "au-9", "si-4"]),
    "cc8.1": ("Change management", "Authorise, test, approve and record changes before release.", ["cm-3"]),
    "a1.2": ("Backup and recovery", "Maintain backup and recovery capability that meets availability goals.", ["cp-9"]),
}

# id -> (status, description, gaps closed, policies, resources)
WORKLOAD = {
    "cc6.1": ("implemented",
              "Submissions, attachments and failed events are encrypted with a customer-managed KMS key that rotates every year. Logs and evidence use a second key, so audit readers cannot decrypt patient data.",
              ["GAP-01", "GAP-02"], ["s3_encryption", "dynamodb_encryption"],
              ["aws_kms_key.data", "aws_kms_key.audit", "aws_s3_bucket_server_side_encryption_configuration.uploads", "aws_dynamodb_table.intake"]),
    "cc6.3": ("implemented",
              "The intake role can write one table and one bucket prefix and send to one queue. It cannot read, list or delete patient data.",
              ["GAP-07"], ["least_privilege"],
              ["aws_iam_role_policy.lambda_inline"]),
    "cc6.6": ("implemented",
              "The function runs in private subnets with no internet route. Its security group and the endpoint policies allow only S3 and DynamoDB, and every bucket blocks public access.",
              ["GAP-05"], ["network_boundary"],
              ["aws_lambda_function.intake", "aws_security_group.lambda", "aws_vpc_endpoint.s3", "aws_vpc_endpoint.dynamodb"]),
    "cc6.7": ("implemented",
              "Each bucket policy denies any request made without TLS. The API endpoint accepts HTTPS only.",
              ["GAP-03"], ["s3_tls_only"],
              ["aws_s3_bucket_policy.uploads"]),
    "cc7.2": ("partial",
              "A multi-region trail records account activity and every read or write of patient data. API, function and network logs are kept for a year, and alarms cover failures, floods, root use and tampering with the trail, keys or vault. The API is throttled. Not implemented: a web application firewall, because AWS WAF cannot attach to an HTTP API, and an on-call process to answer the alarms.",
              ["GAP-06", "GAP-08"], ["workload_monitoring", "api_monitoring", "audit_evidence"],
              ["aws_cloudtrail.main", "aws_flow_log.main", "aws_apigatewayv2_stage.default", "aws_cloudwatch_metric_alarm.trail"]),
    "a1.2": ("partial",
             "Attachments are versioned and the submissions table can be restored to any second in the last 35 days. Not implemented: a scheduled restore test and a second region.",
             ["GAP-04"], ["data_recovery"],
             ["aws_s3_bucket_versioning.uploads", "aws_dynamodb_table.intake"]),
}

PIPELINE = {
    "cc8.1": ("implemented",
              "Every change is planned, checked by the policy suite and applied from the same plan file. A finding stops the run before Apply. Signed evidence of each release goes to a write-once vault.",
              [], ["plan_integrity"],
              [".github/workflows/grc-gate.yml"]),
    "cc7.1": ("implemented",
              "A daily job compares live settings with code and fails when they differ, then runs the policy suite again.",
              [], [],
              [".github/workflows/drift.yml"]),
}


def uid(*parts):
    return str(uuid.uuid5(SEED, "/".join(parts)))


def prop(name, value):
    return {"name": name, "ns": NS, "value": value}


def metadata(title):
    return {"title": title, "last-modified": LAST_MODIFIED, "version": VERSION, "oscal-version": OSCAL_VERSION}


def label(control_id):
    return control_id.upper()


def build_catalog():
    controls = [
        {
            "id": cid,
            "title": title,
            "props": [{"name": "label", "value": label(cid)}] + [prop("nist-sp-800-53-r5", n) for n in nist],
            "parts": [{"id": f"{cid}_smt", "name": "statement", "prose": summary}],
        }
        for cid, (title, summary, nist) in CRITERIA.items()
    ]
    meta = metadata("SOC 2 Trust Services Criteria (2017): criteria in scope for patient intake")
    meta["remarks"] = "Working catalog. Titles and statements are our own summaries. The authoritative text is AICPA TSP Section 100."
    return {"catalog": {
        "uuid": uid("catalog"),
        "metadata": meta,
        "groups": [
            {"id": "common-criteria", "title": "Common Criteria (Security)", "controls": [c for c in controls if c["id"].startswith("cc")]},
            {"id": "availability", "title": "Availability", "controls": [c for c in controls if c["id"].startswith("a")]},
        ],
    }}


def build_profile():
    return {"profile": {
        "uuid": uid("profile"),
        "metadata": metadata("SOC 2 criteria claimed by the patient intake system"),
        "imports": [{"href": CATALOG_URL, "include-controls": [{"with-ids": sorted({*WORKLOAD, *PIPELINE})}]}],
        "merge": {"as-is": True},
    }}


def requirements(component, controls, evidence):
    items = []
    # Direct link to the signed object, plus its hash and lock in back-matter.
    proof = []
    for e in evidence:
        proof.append({"href": e["uri"], "rel": "evidence", "text": "Signed evidence bundle in the Object Lock vault"})
        proof.append({"href": f"#{uid('evidence', e['sha256'])}", "rel": "evidence-details"})
    for cid, (status, description, gaps, policies, resources) in controls.items():
        links = [{"href": f"../../policies/soc2/{p}.rego", "rel": "policy"} for p in policies]
        links += proof
        item = {
            "uuid": uid(component, cid),
            "control-id": cid,
            "description": description,
            "props": [prop("implementation-status", status)]
            + [prop("closes-gap", g) for g in gaps]
            + [prop("terraform-resource" if r.startswith("aws_") else "implemented-by", r) for r in resources],
        }
        if links:
            item["links"] = links
        items.append(item)
    return items


def build_component(evidence):
    def component(key, kind, title, description, controls):
        return {
            "uuid": uid("component", key),
            "type": kind,
            "title": title,
            "description": description,
            "control-implementations": [{
                "uuid": uid("implementation", key),
                "source": CATALOG_URL,
                "description": "SOC 2 Trust Services Criteria (2017), Security and Availability categories.",
                "implemented-requirements": requirements(key, controls, evidence),
            }],
        }

    definition = {
        "uuid": uid("component-definition"),
        "metadata": metadata("Acme Health patient intake: component definition"),
        "components": [
            component("workload", "service", "Patient intake API", "API Gateway, Lambda, DynamoDB and S3 workload that receives patient submissions, with its Terraform control baseline.", WORKLOAD),
            component("pipeline", "software", "GRC gate", "GitHub Actions pipeline that checks, applies, signs and stores evidence for every change.", PIPELINE),
        ],
    }
    if evidence:
        definition["back-matter"] = {"resources": [
            {
                "uuid": uid("evidence", e["sha256"]),
                "title": f"Signed evidence bundle for commit {e['commit'][:12]}",
                "description": f"Collected {e['collected_at']} by {e['run']}. Object version {e['version_id']}, locked until {e['retain_until']}.",
                "rlinks": [{"href": e["uri"], "media-type": "application/gzip", "hashes": [{"algorithm": "SHA-256", "value": e["sha256"]}]}],
            }
            for e in evidence
        ]}
    return {"component-definition": definition}


def main():
    evidence_file = OSCAL / "evidence.json"
    evidence = json.loads(evidence_file.read_text()) if evidence_file.exists() else []
    stale = []
    for name, content in (
        ("catalogs/soc2-tsc-2017.json", build_catalog()),
        ("profiles/soc2-intake.json", build_profile()),
        ("components/acme-health-intake.json", build_component(evidence)),
    ):
        text = json.dumps(content, indent=2) + "\n"
        path = OSCAL / name
        if "--check" in sys.argv:
            if not path.exists() or path.read_text() != text:
                stale.append(name)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            print("wrote", path.relative_to(ROOT))
    if stale:
        sys.exit(f"Out of date: {', '.join(stale)}. Run: make oscal")


if __name__ == "__main__":
    main()
