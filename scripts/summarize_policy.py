#!/usr/bin/env python3
"""Print conftest JSON results as a Markdown table."""

import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    results = json.load(handle)

policies = {r["namespace"] for r in results if r["namespace"].startswith("compliance.") and not r["namespace"].endswith("_test")}
findings = [f for r in results for f in r.get("failures") or []]
if not findings:
    print(f"**Policy Check passed.** {len(policies)} policies evaluated, no findings.")
else:
    print(f"**Policy Check failed.** {len(findings)} finding(s).\n")
    print("| SOC 2 | Gap | Resource | Finding |\n|---|---|---|---|")
    for finding in findings:
        meta = finding["metadata"]
        text = finding["msg"].split(": ", 1)[1]
        print(f"| {meta['control']} | {meta['gap']} | `{meta['resource']}` | {text} |")
