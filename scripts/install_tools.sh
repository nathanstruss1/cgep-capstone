#!/usr/bin/env bash
# Install pinned CLI tools on a GitHub runner, checking each published SHA-256.
set -euo pipefail

bin="${RUNNER_TEMP:-/tmp}/tools"
mkdir -p "$bin"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fetch() { # url sha256
  curl -sSfL --retry 3 -o "$work/download" "$1"
  echo "$2  $work/download" | sha256sum --check --quiet
}

for tool in "$@"; do
  case "$tool" in
    opa)
      fetch https://github.com/open-policy-agent/opa/releases/download/v1.4.2/opa_linux_amd64_static \
        2c0ccdbbe0b8e2a5d12d9c42d92f1f34f494ffb32d1f3c4ddc36101be637d66f
      install -m 0755 "$work/download" "$bin/opa"
      ;;
    conftest)
      fetch https://github.com/open-policy-agent/conftest/releases/download/v0.60.0/conftest_0.60.0_Linux_x86_64.tar.gz \
        77d3ccfc66ed5722014d1a96a6b0f21376e74b8fefec1374f4ca28decc45cc92
      tar -xzf "$work/download" -C "$bin" conftest
      ;;
    gitleaks)
      fetch https://github.com/gitleaks/gitleaks/releases/download/v8.24.3/gitleaks_8.24.3_linux_x64.tar.gz \
        9991e0b2903da4c8f6122b5c3186448b927a5da4deef1fe45271c3793f4ee29c
      tar -xzf "$work/download" -C "$bin" gitleaks
      ;;
    *)
      echo "unknown tool: $tool" >&2
      exit 1
      ;;
  esac
done

if [[ -n "${GITHUB_PATH:-}" ]]; then
  echo "$bin" >> "$GITHUB_PATH"
fi
