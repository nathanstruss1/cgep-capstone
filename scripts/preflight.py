#!/usr/bin/env python3
"""Catch the things that fail a submission automatically."""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, text=True, capture_output=True, check=True).stdout


tracked = git("ls-files").splitlines()
ever_committed = set(git("log", "--all", "--pretty=format:", "--name-only").split())
problems = []

if "README.md" not in tracked:
    problems.append("README.md is not committed at the repository root")
plan_output = re.compile(r"(^|/)(plan\.(json|txt)|.*\.tfplan|.*\.tfstate(\..*)?|\.terraform/.*)$")
problems += [f"Terraform output in history: {f}" for f in sorted(ever_committed) if plan_output.search(f)]
for name in ("README.md", "WRITEUP.md", "COMPLIANCE.md", ".github/CODEOWNERS"):
    if not (ROOT / name).is_file():
        problems.append(f"{name} is missing")
        continue
    text = (ROOT / name).read_text(encoding="utf-8")
    if "YOUR CALL" in text or "GITHUB_OWNER" in text:
        problems.append(f"{name} still has a placeholder to fill in")
evidence = ROOT / "oscal" / "evidence.json"
if not evidence.exists() or not json.loads(evidence.read_text()):
    problems.append("OSCAL has no signed evidence yet: run scripts/verify_evidence.sh with --link")
if git("status", "--porcelain").strip():
    problems.append("there are uncommitted changes")

for problem in problems:
    print("FIX ", problem)
print("Ready to submit." if not problems else f"{len(problems)} item(s) to fix.")
sys.exit(bool(problems))
