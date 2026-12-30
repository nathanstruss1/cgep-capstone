#!/usr/bin/env bash
# Create a branch that puts GAP-04 back, to show the gate blocking a merge.
# Push it, open a pull request, let it fail, then close it without merging.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! git diff --quiet HEAD; then
  echo "Commit your changes first" >&2
  exit 1
fi
git switch --create demo/reintroduce-gap-04 main
python3 - << 'EOF'
from pathlib import Path

path = Path("terraform/baseline_uploads.tf")
text = path.read_text()
old = 'status = "Enabled"\n  }\n}'
assert text.count(old) == 1, "expected one versioning block"
path.write_text(text.replace(old, 'status = "Suspended"\n  }\n}'))
EOF
git commit --all --message "Demo: suspend versioning on the uploads bucket (GAP-04)"
echo "Next: git push --set-upstream origin demo/reintroduce-gap-04"
