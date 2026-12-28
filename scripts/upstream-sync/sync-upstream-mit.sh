#!/usr/bin/env bash
# Sync the MIT-only core of fleetdm/fleet into Noosphere.
#
# The script clones upstream into a temporary directory, purges the proprietary
# `ee/` tree and the CC BY-SA `docs/` tree from its history with
# git-filter-repo, validates that no forbidden paths remain in the filtered
# history/diff, and (outside --dry-run) updates the `upstream-mit` branch,
# merges it into a PR branch, runs the license-taint gate, and opens/updates a
# PR labeled `upstream` against `main`.
#
# Usage:
#   scripts/upstream-sync/sync-upstream-mit.sh [--dry-run] [--upstream-url URL]
#                                              [--upstream-ref REF]
set -euo pipefail

dry_run=false
upstream_url="${NOOSPHERE_UPSTREAM_URL:-https://github.com/fleetdm/fleet.git}"
upstream_ref="${NOOSPHERE_UPSTREAM_REF:-main}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

while [ "$#" -gt 0 ]; do
	case "$1" in
	--dry-run)
		dry_run=true
		shift
		;;
	--upstream-url)
		[ "$#" -ge 2 ] || {
			echo "usage: $0 [--dry-run] [--upstream-url URL] [--upstream-ref REF]" >&2; exit 2
		}
		upstream_url="$2"
		shift 2
		;;
	--upstream-ref)
		[ "$#" -ge 2 ] || {
			echo "usage: $0 [--dry-run] [--upstream-url URL] [--upstream-ref REF]" >&2; exit 2
		}
		upstream_ref="$2"
		shift 2
		;;
	*)
		echo "usage: $0 [--dry-run] [--upstream-url URL] [--upstream-ref REF]" >&2
		exit 2
		;;
	esac
done

if ! command -v git-filter-repo >/dev/null 2>&1; then
	echo "ERROR: git-filter-repo is required (pip install git-filter-repo)" >&2
	exit 1
fi

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/noosphere-upstream-sync-XXXXXX")"
trap 'rm -rf "$work_dir"' EXIT

echo "Cloning $upstream_url ($upstream_ref) into $work_dir/upstream..."
git clone --quiet --single-branch --branch "$upstream_ref" --no-tags "$upstream_url" "$work_dir/upstream"
upstream_sha="$(git -C "$work_dir/upstream" rev-parse HEAD)"
echo "Upstream HEAD: $upstream_sha"

echo "Purging ee/ and docs/ from upstream history with git filter-repo..."
git -C "$work_dir/upstream" filter-repo --invert-paths --path ee/ --path docs/ --force >/dev/null
filtered_sha="$(git -C "$work_dir/upstream" rev-parse HEAD)"
echo "Filtered HEAD: $filtered_sha"

# Verify the entire filtered history/tree contains no ee/ or docs/ paths.
forbidden_history="$(git -C "$work_dir/upstream" log --all --name-only --pretty=format: | grep -E '^(ee|docs)/' | sort -u || true)"
if [ -n "$forbidden_history" ]; then
	echo "ERROR: filtered upstream history still contains forbidden paths:" >&2
	printf '%s\n' "$forbidden_history" >&2
	exit 1
fi

# Compute the changed paths relative to the filtered upstream base used to seed
# Noosphere (upstream-mit-base), or across the full filtered history if that
# commit is not present in the filtered clone.
base_commit=""
if git -C "$repo_root" rev-parse -q --verify 'upstream-mit-base^{commit}' >/dev/null 2>&1; then
	candidate="$(git -C "$repo_root" rev-parse 'upstream-mit-base^{commit}')"
	if git -C "$work_dir/upstream" cat-file -e "${candidate}^{commit}" 2>/dev/null; then
		base_commit="$candidate"
	fi
fi
if [ -n "$base_commit" ]; then
	echo "Diffing filtered upstream against upstream-mit-base ($base_commit)..."
	changed_paths="$(git -C "$work_dir/upstream" diff --name-only "$base_commit" "$filtered_sha")"
else
	echo "upstream-mit-base commit not found in filtered clone; checking full filtered history path set..."
	changed_paths="$(git -C "$work_dir/upstream" log --all --name-only --pretty=format: | sort -u)"
fi

if printf '%s\n' "$changed_paths" | grep -E '^(ee|docs)/' >/dev/null 2>&1; then
	echo "ERROR: filtered upstream diff contains forbidden ee/ or docs/ paths:" >&2
	printf '%s\n' "$changed_paths" | grep -E '^(ee|docs)/' >&2
	exit 1
fi
changed_count="$(printf '%s\n' "$changed_paths" | grep -c . || true)"
echo "MIT-only filtered diff: $changed_count changed path(s), zero ee/ or docs/ paths."

if [ "$dry_run" = true ]; then
	echo "DRY RUN OK: upstream ${upstream_sha} filtered to ${filtered_sha}; no ee/ or docs/ paths in filtered history or diff."
	exit 0
fi

if ! git -C "$repo_root" diff --quiet || ! git -C "$repo_root" diff --cached --quiet; then
	echo "ERROR: working tree in $repo_root is not clean; refusing to sync." >&2
	exit 1
fi

# Fetch the filtered history into a local upstream-mit branch.
git -C "$repo_root" fetch --quiet --no-tags "$work_dir/upstream" "+refs/heads/${upstream_ref}:refs/heads/upstream-mit"

# If main already contains filtered_sha, there is nothing to sync.
if git -C "$repo_root" merge-base --is-ancestor "$filtered_sha" main 2>/dev/null; then
	echo "No upstream MIT-only changes to merge; main already contains $filtered_sha."
	exit 0
fi

pr_branch="upstream-sync/$(date -u +%Y%m%d)"
git -C "$repo_root" checkout -q -B "$pr_branch"
if ! git -C "$repo_root" -c user.name="noosphere-upstream-sync" -c user.email="noosphere-upstream-sync@users.noreply.github.com" \
	merge --no-edit -m "chore(upstream): merge MIT-only fleetdm/fleet ${upstream_sha}" upstream-mit; then
	echo "ERROR: upstream MIT-only merge has conflicts; resolve them manually on a local branch." >&2
	git -C "$repo_root" merge --abort || true
	exit 1
fi

# Blocking license-taint check on the merged tree.
bash "$repo_root/scripts/ci/license-taint-gate.sh" "$repo_root"

# Push upstream-mit (force-with-lease only when the remote branch exists).
remote_sha="$(git -C "$repo_root" ls-remote --heads origin upstream-mit | awk '{print $1}')"
if [ -n "$remote_sha" ]; then
	git -C "$repo_root" push --quiet --force-with-lease="refs/heads/upstream-mit:${remote_sha}" origin "refs/heads/upstream-mit:refs/heads/upstream-mit"
else
	git -C "$repo_root" push --quiet origin "refs/heads/upstream-mit:refs/heads/upstream-mit"
fi
git -C "$repo_root" push --quiet --force-with-lease origin "refs/heads/${pr_branch}:refs/heads/${pr_branch}"

pr_title="chore(upstream): sync MIT-only fleetdm/fleet ${upstream_sha:0:12}"
pr_body="$(cat <<EOF
## Automated MIT-only upstream sync

- Upstream: \`fleetdm/fleet@${upstream_sha}\` (\`${upstream_ref}\`)
- Filtered MIT-only commit: \`${filtered_sha}\` (\`ee/\` and \`docs/\` purged with \`git filter-repo\`)
- Branch \`upstream-mit\` updated and merged into \`${pr_branch}\`
- \`scripts/ci/license-taint-gate.sh\` passed on the merged tree
EOF
)"

gh label create upstream --description "Automated MIT-only upstream sync" --color 0e8a16 >/dev/null 2>&1 || true
existing_pr="$(gh pr list --head "$pr_branch" --base main --json number --jq '.[0].number // empty')"
if [ -n "$existing_pr" ]; then
	gh pr edit "$existing_pr" --title "$pr_title" --body "$pr_body" >/dev/null
	echo "Updated PR #$existing_pr for $pr_branch"
else
	gh pr create --base main --head "$pr_branch" --title "$pr_title" --body "$pr_body" --label upstream
fi
