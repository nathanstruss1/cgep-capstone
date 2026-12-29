#!/usr/bin/env python3
"""Follow every control from gap to policy to OSCAL to catalog.

Fails if any link in the chain is missing, so the mapping cannot quietly
drift away from the code.
"""

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
errors = []

catalog = json.loads((ROOT / "oscal/catalogs/soc2-tsc-2017.json").read_text())["catalog"]
catalog_ids = {c["id"].upper() for g in catalog["groups"] for c in g["controls"]}

profile = json.loads((ROOT / "oscal/profiles/soc2-intake.json").read_text())["profile"]
selected = {i.upper() for imp in profile["imports"] for sel in imp["include-controls"] for i in sel["with-ids"]}

claims = {}  # control -> policy files its OSCAL entry links to
oscal_gaps, resources = set(), set()
definition = json.loads((ROOT / "oscal/components/acme-health-intake.json").read_text())["component-definition"]
for component in definition["components"]:
    for implementation in component["control-implementations"]:
        for requirement in implementation["implemented-requirements"]:
            control = requirement["control-id"].upper()
            links = [link["href"] for link in requirement.get("links", []) if link["rel"] == "policy"]
            claims.setdefault(control, set()).update(links)
            for item in requirement["props"]:
                if item["name"] == "closes-gap":
                    oscal_gaps.add(item["value"])
                if item["name"] in ("terraform-resource", "implemented-by"):
                    resources.add(item["value"])

for control, links in claims.items():
    if control not in catalog_ids:
        errors.append(f"OSCAL control {control} is not in the catalog")
    errors += [f"{control} links to missing {link}" for link in links if not (ROOT / "oscal/components" / link).resolve().is_file()]

if selected != set(claims):
    errors.append(f"profile and component disagree on {sorted(selected ^ set(claims))}")

terraform = "".join(p.read_text() for p in (ROOT / "terraform").glob("*.tf"))
for resource in resources:
    if resource.startswith("aws_"):
        kind, name = resource.split(".")
        if f'resource "{kind}" "{name}"' not in terraform:
            errors.append(f"OSCAL names {resource}, which is not in terraform/")
    elif not (ROOT / resource).is_file():
        errors.append(f"OSCAL names missing file {resource}")

policy_gaps, rows = set(), []
policies = sorted(p for p in (ROOT / "policies/soc2").glob("*.rego") if not p.stem.endswith("_test"))
for policy in policies:
    text = policy.read_text()
    block = re.search(r"# METADATA\n((?:#.*\n)+)package", text)
    if not block:
        errors.append(f"{policy.name} has no METADATA block")
        continue
    custom = yaml.safe_load(re.sub(r"^# ?", "", block.group(1), flags=re.M))["custom"]
    if custom["framework"] != "soc2":
        errors.append(f"{policy.name} declares framework {custom['framework']}")
    for field in ("severity", "remediation"):
        if not custom.get(field):
            errors.append(f"{policy.name} has no {field}")
    declared = set(custom["controls"])
    emitted = set(re.findall(r'plan\.finding\("([^"]+)"', text))
    if declared != emitted:
        errors.append(f"{policy.name} declares {sorted(declared)} but reports {sorted(emitted)}")
    for control in declared:
        if control not in catalog_ids:
            errors.append(f"{policy.name}: {control} is not in the catalog")
        if f"../../policies/soc2/{policy.name}" not in claims.get(control, set()):
            errors.append(f"{policy.name}: OSCAL {control} does not link to it")
    if not policy.with_name(f"{policy.stem}_test.rego").is_file():
        errors.append(f"{policy.name} has no unit tests")
    policy_gaps |= set(custom["gaps"])
    rows.append((policy.stem, ", ".join(sorted(declared)), ", ".join(custom["gaps"]) or "-"))

expected = {f"GAP-0{n}" for n in range(1, 9)}
if missing := expected - policy_gaps:
    errors.append(f"no policy detects {sorted(missing)}")
if missing := expected - oscal_gaps:
    errors.append(f"OSCAL does not explain {sorted(missing)}")

for row in rows:
    print("{:<22}{:<8}{}".format(*row))
for error in errors:
    print("ERROR", error)
print(f"\n{len(policies)} policies, {len(claims)} controls, {len(errors)} broken links")
sys.exit(bool(errors))
