#!/usr/bin/env bash
# Blocking license-taint gate for Noosphere.
#
# Fails closed when:
#   * any tracked or untracked path is under the proprietary `ee/` tree,
#   * any `docs/` path is not part of Noosphere's own MIT documentation allowlist
#     (upstream Fleet docs are CC BY-SA 4.0, not MIT),
#   * any tracked or untracked file imports the upstream proprietary module
#     subtree or carries the upstream proprietary license name/file reference,
#   * the root LICENSE lost the required MIT copyright notices or grant.
#
# Usage: scripts/ci/license-taint-gate.sh [repo-root]
set -euo pipefail

repo_root="${1:-$(git rev-parse --show-toplevel)}"
cd "$repo_root"

# Build the forbidden content patterns dynamically so this script itself never
# self-matches the content scan.
ee_mod="fleetdm/fleet/v4/e""e"
ee_license="Fleet EE Lic""ense"
ee_file="ee/LI""CENSE"
content_pattern="(${ee_mod}|${ee_license}|${ee_file})"

fail=0
violations=()

# All candidate paths: tracked + untracked (non-ignored).
mapfile -t paths < <({
	git ls-files
	git ls-files --others --exclude-standard
} | sort -u)

for path in "${paths[@]}"; do
	case "$path" in
	ee/*)
		violations+=("forbidden path in proprietary tree: $path")
		fail=1
		;;
	docs/*)
		case "$path" in
		docs/GROUND_TRUTH.md | docs/FEATURE_DISCOVERY.md | docs/NOTES.md | docs/CLEAN_ROOM_LOG.md | docs/spikes/* | docs/solutions/macos/scripts/delete-duplicate-scep-certificates.sh) ;;
		*)
			violations+=("forbidden docs path (upstream docs are CC BY-SA 4.0, not MIT): $path")
			fail=1
			;;
		esac
		;;
	esac
done

# Content scan over tracked files (-I skips binary files; -E extended regex).
grep_rc=0
git grep -nIE "$content_pattern" -- . || grep_rc=$?
if [ "$grep_rc" -eq 0 ]; then
	violations+=("tracked files contain a forbidden proprietary import or license reference (see matches above)")
	fail=1
elif [ "$grep_rc" -gt 1 ]; then
	violations+=("git grep failed with exit code $grep_rc during content scan")
	fail=1
fi

# Untracked files are not scanned by git grep; scan them explicitly.
for path in "${paths[@]}"; do
	if git ls-files --error-unmatch -- "$path" >/dev/null 2>&1; then
		continue
	fi
	[ -f "$path" ] || continue
	file_rc=0
	grep -nIE "$content_pattern" -- "$path" || file_rc=$?
	if [ "$file_rc" -eq 0 ]; then
		violations+=("untracked file contains a forbidden proprietary import or license reference: $path")
		fail=1
	elif [ "$file_rc" -gt 1 ]; then
		violations+=("grep failed with exit code $file_rc while scanning $path")
		fail=1
	fi
done

# Required MIT copyright notices and grant in root LICENSE.
if [ ! -f LICENSE ]; then
	violations+=("root LICENSE is missing")
	fail=1
else
	for required in \
		"Copyright (c) 2020-present Fleet Device Management Inc" \
		"Copyright (c) 2017 Kolide" \
		"Heretek-AI"; do
		if ! grep -Fq -- "$required" LICENSE; then
			violations+=("root LICENSE is missing required notice: $required")
			fail=1
		fi
	done
	if ! grep -Fq -- "Permission is hereby granted, free of charge" LICENSE; then
		violations+=("root LICENSE is missing the MIT permission grant")
		fail=1
	fi
fi

if [ "$fail" -ne 0 ]; then
	echo "ERROR: license-taint-gate failed:" >&2
	for violation in "${violations[@]}"; do
		echo "  - $violation" >&2
	done
	exit 1
fi
echo "license-taint-gate: OK (no proprietary paths/imports/license text; LICENSE notices intact)"
