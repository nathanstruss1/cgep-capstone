#!/usr/bin/env python3
"""Prove the gate fails closed.

Plans the governed stack against a local mock of AWS (moto), checks that it
passes, then puts each starter gap back one at a time and checks that the
policy responsible for that gap blocks the plan. No AWS account is needed.

    python3 tests/gap_regression.py            # uses terraform
    TF_BIN=tofu python3 tests/gap_regression.py
"""

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TF = os.environ.get("TF_BIN", "terraform")
PORT = int(os.environ.get("MOTO_PORT", "5599"))
ENV = {
    **os.environ,
    "AWS_ENDPOINT_URL": f"http://127.0.0.1:{PORT}",
    "AWS_ACCESS_KEY_ID": "testing",
    "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_REGION": "us-east-1",
    "AWS_S3_USE_PATH_STYLE": "true",
    "NO_PROXY": "127.0.0.1,localhost",
    "TF_IN_AUTOMATION": "1",
}
ENV.pop("AWS_PROFILE", None)
ENV.pop("AWS_SESSION_TOKEN", None)


def drop_block(text, header):
    """Remove one top-level block, from its header line to its closing brace."""
    start = text.index(header)
    end = text.index("\n}\n", start) + 3
    return text[:start] + text[end:]


def drop_nested(text, name):
    """Remove one two-space-indented nested block."""
    new, count = re.subn(rf"\n  {name} \{{.*?\n  \}}\n", "\n", text, count=1, flags=re.S)
    if count != 1:
        raise ValueError(f"nested block {name} not found")
    return new


def swap(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"expected exactly one match for {old!r}")
    return text.replace(old, new)


BROAD_POLICY = """policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "dynamodb:*", Resource = aws_dynamodb_table.intake.arn },
      { Effect = "Allow", Action = "s3:*", Resource = [aws_s3_bucket.uploads.arn, "${aws_s3_bucket.uploads.arn}/*"] },
    ]
  })"""

# case name -> (gap expected in the findings, file, edit)
CASES = {
    "GAP-01 no SSE-KMS": ("GAP-01", "baseline_uploads.tf", lambda t: drop_block(t, 'resource "aws_s3_bucket_server_side_encryption_configuration" "uploads"')),
    "GAP-01 AWS-managed key": ("GAP-01", "baseline_uploads.tf", lambda t: swap(t, "      kms_master_key_id = aws_kms_key.data.arn\n", "")),
    "GAP-02 default key": ("GAP-02", "main.tf", lambda t: drop_nested(t, "server_side_encryption")),
    "GAP-03 no TLS policy": ("GAP-03", "baseline_uploads.tf", lambda t: drop_block(t, 'resource "aws_s3_bucket_policy" "uploads"')),
    "GAP-03 deny narrowed": ("GAP-03", "baseline_uploads.tf", lambda t: swap(t, 'actions   = ["s3:*"]', 'actions   = ["s3:GetObject"]')),
    "GAP-04 suspended": ("GAP-04", "baseline_uploads.tf", lambda t: swap(t, 'status = "Enabled"\n  }\n}', 'status = "Suspended"\n  }\n}')),
    "GAP-05 outside VPC": ("GAP-05", "main.tf", lambda t: drop_nested(t, "vpc_config")),
    "GAP-06 no concurrency": ("GAP-06", "main.tf", lambda t: swap(t, "  reserved_concurrent_executions = var.lambda_reserved_concurrency\n", "")),
    "GAP-06 no DLQ": ("GAP-06", "main.tf", lambda t: drop_nested(t, "dead_letter_config")),
    "GAP-06 no tracing": ("GAP-06", "main.tf", lambda t: drop_nested(t, "tracing_config")),
    "GAP-07 starter policy": ("GAP-07", "main.tf", lambda t: swap(t, "policy = data.aws_iam_policy_document.lambda_data.json", BROAD_POLICY)),
    "GAP-07 wildcard": ("GAP-07", "main.tf", lambda t: swap(t, '["dynamodb:PutItem"]', '["dynamodb:*"]')),
    "GAP-08 no access log": ("GAP-08", "main.tf", lambda t: drop_nested(t, "access_log_settings")),
    "GAP-08 no throttle": ("GAP-08", "main.tf", lambda t: drop_nested(t, "default_route_settings")),
}


def run(*args, cwd, check=True):
    result = subprocess.run(args, cwd=cwd, env=ENV, text=True, capture_output=True)
    if check and result.returncode:
        sys.exit(f"{' '.join(args)} failed:\n{result.stdout}\n{result.stderr}")
    return result


def evaluate(workdir):
    """Plan the directory and return the policy findings."""
    run(TF, "plan", "-input=false", "-lock=false", "-out=regression.tfplan", cwd=workdir)
    shown = run(TF, "show", "-json", "regression.tfplan", cwd=workdir).stdout
    (workdir / "regression.json").write_text(shown)
    result = run(
        "conftest", "test", "regression.json", "--policy", str(ROOT / "policies"),
        "--all-namespaces", "--output", "json", cwd=workdir, check=False,
    )
    if result.returncode not in (0, 1):
        sys.exit(f"conftest error:\n{result.stderr}")
    findings = [f for r in json.loads(result.stdout) for f in r.get("failures") or []]
    if bool(findings) != bool(result.returncode):
        sys.exit(f"conftest exit code {result.returncode} disagrees with its findings")
    return findings


def start_moto():
    server = subprocess.Popen(
        ["moto_server", "-H", "127.0.0.1", "-p", str(PORT)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    for _ in range(60):
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", PORT)) == 0:
                return server
        time.sleep(0.5)
    server.terminate()
    sys.exit("moto_server did not start")


def main():
    failed = 0
    server = start_moto()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "terraform"
            shutil.copytree(
                ROOT / "terraform", work,
                ignore=shutil.ignore_patterns(".terraform", "*.tfstate*", "*.tfplan", "backend.hcl"),
            )
            (work / "backend_override.tf").write_text('terraform {\n  backend "local" {}\n}\n')
            run(TF, "init", "-input=false", cwd=work)

            findings = evaluate(work)
            print(f"{'PASS' if not findings else 'FAIL'}  governed stack has no findings")
            for finding in findings:
                print("      ", finding["msg"])
            if findings:
                sys.exit("The stack already breaks a policy, so the gap tests were not run.")

            for name, (gap, filename, edit) in CASES.items():
                path = work / filename
                original = path.read_text()
                path.write_text(edit(original))
                findings = evaluate(work)
                path.write_text(original)
                gaps = {f.get("metadata", {}).get("gap") for f in findings}
                caught = gap in gaps
                failed += not caught
                print(f"{'PASS' if caught else 'FAIL'}  {name}: {len(findings)} finding(s) {sorted(gaps - {None})}")
    finally:
        server.terminate()
    print(f"\n{len(CASES) + 1 - failed} of {len(CASES) + 1} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
