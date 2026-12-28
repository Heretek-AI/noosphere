#!/usr/bin/env bash
# Regression test for scripts/ci/license-taint-gate.sh.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
gate="$repo_root/scripts/ci/license-taint-gate.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

git -C "$tmp" init -q
git -C "$tmp" config user.email "test@example.com"
git -C "$tmp" config user.name "Test Runner"
cp "$repo_root/LICENSE" "$tmp/LICENSE"
mkdir -p "$tmp/docs/spikes" "$tmp/src"
printf '# Notes\n' >"$tmp/docs/NOTES.md"
printf 'package main\n' >"$tmp/src/main.go"
git -C "$tmp" add LICENSE docs/NOTES.md src/main.go
git -C "$tmp" commit -q -m "init"

expect_exit() {
	local expected="$1" label="$2"
	local rc=0
	bash "$gate" "$tmp" >/dev/null 2>&1 || rc=$?
	if [ "$rc" -ne "$expected" ]; then
		echo "FAIL: $label (expected exit $expected, got $rc)" >&2
		exit 1
	fi
}

expect_exit 0 "clean repo passes"

# 1. Proprietary ee/ path (untracked sabotage test, as in M4 acceptance).
mkdir -p "$tmp/ee"
printf 'package ee\n' >"$tmp/ee/test.go"
expect_exit 1 "ee/test.go fails the gate"
rm -rf "$tmp/ee"

# 2. Upstream CC BY-SA docs path.
printf '# Upstream docs\n' >"$tmp/docs/upstream-guide.md"
expect_exit 1 "non-allowlisted docs path fails the gate"
rm -f "$tmp/docs/upstream-guide.md"

# 3. Forbidden content: upstream proprietary import reference (split to keep this test file clean).
import_line="\"github.com/fleetdm/fleet/v4/e""e/server/licensing\""
printf 'package main\n// %s\n' "$import_line" >"$tmp/src/tainted.go"
expect_exit 1 "forbidden import reference fails the gate"
rm -f "$tmp/src/tainted.go"

# 4. Forbidden content: proprietary license text (split to keep this test file clean).
license_text="Fleet EE Lic""ense"
printf '// %s\n' "$license_text" >"$tmp/src/notice.go"
expect_exit 1 "proprietary license text fails the gate"
rm -f "$tmp/src/notice.go"

# 5. Missing required MIT copyright notice.
sed -i '/Copyright (c) 2017 Kolide/d' "$tmp/LICENSE"
expect_exit 1 "LICENSE missing Kolide notice fails the gate"

echo "test-license-taint-gate.sh: all checks passed"
